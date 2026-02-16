package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"strconv"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/bcrypt"
)

type user struct {
	Username string
	Password []byte
	PubKey  string
	Token   string
	Conn    *websocket.Conn
	Send    chan []byte
	Online  bool
	Last    time.Time
}

type message struct {
	ID         string            `json:"id"`
	Room       string            `json:"room"`
	Sender     string            `json:"sender"`
	Text       string            `json:"text"`
	Parent     string            `json:"parent,omitempty"`
	Timestamp  int64             `json:"timestamp"`
	Reactions  map[string]int    `json:"reactions,omitempty"`
	Attachments []string         `json:"attachments,omitempty"`
}

type room struct {
	Name     string
	Messages []*message
	Members  map[string]bool
	Mx       sync.Mutex
}

type tokenInfo struct {
	Username string
	Expiry   time.Time
}

type hub struct {
	Users  map[string]*user
	Rooms  map[string]*room
	Tokens map[string]tokenInfo
	Mx     sync.Mutex
}

var H = &hub{Users: make(map[string]*user), Rooms: make(map[string]*room), Tokens: make(map[string]tokenInfo)}

var uploadDir = "uploads"
var tokenTTL = 24 * time.Hour
var maxUploadSize int64 = 32 << 20

var loginCounts = make(map[string]int)
var loginLast = make(map[string]time.Time)
var loginMx sync.Mutex

var upgrader = websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

func genID(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func saveUpload(f multipart.File, h *multipart.FileHeader) (string, error) {
	os.MkdirAll(uploadDir, 0700)
	ext := filepath.Ext(h.Filename)
	name := genID(12) + ext
	path := filepath.Join(uploadDir, name)
	out, err := os.Create(path)
	if err != nil {
		return "", err
	}
	defer out.Close()
	_, err = io.Copy(out, f)
	if err != nil {
		return "", err
	}
	return "/" + uploadDir + "/" + name, nil
}

func register(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		PubKey   string `json:"pubkey"`
	}
	json.NewDecoder(r.Body).Decode(&req)
	if req.Username == "" || req.Password == "" {
		http.Error(w, "bad", 400)
		return
	}
	H.Mx.Lock()
	defer H.Mx.Unlock()
	if _, ok := H.Users[req.Username]; ok {
		http.Error(w, "exists", 409)
		return
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	tkn := genID(18)
	expiry := time.Now().Add(tokenTTL)
	u := &user{Username: req.Username, Password: hash, PubKey: req.PubKey, Token: tkn, Send: make(chan []byte, 32), Online: false}
	H.Users[req.Username] = u
	H.Tokens[tkn] = tokenInfo{Username: req.Username, Expiry: expiry}
	json.NewEncoder(w).Encode(map[string]string{"token": tkn})
}

func login(w http.ResponseWriter, r *http.Request) {
	var req struct{ Username, Password string }
	json.NewDecoder(r.Body).Decode(&req)
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	loginMx.Lock()
	if c := loginCounts[ip]; c > 10 && time.Since(loginLast[ip]) < time.Minute {
		loginMx.Unlock()
		http.Error(w, "too many attempts", 429)
		return
	}
	loginMx.Unlock()
	H.Mx.Lock()
	u, ok := H.Users[req.Username]
	H.Mx.Unlock()
	if !ok {
		loginMx.Lock()
		loginCounts[ip]++
		loginLast[ip] = time.Now()
		loginMx.Unlock()
		http.Error(w, "no user", 404)
		return
	}
	if bcrypt.CompareHashAndPassword(u.Password, []byte(req.Password)) != nil {
		loginMx.Lock()
		loginCounts[ip]++
		loginLast[ip] = time.Now()
		loginMx.Unlock()
		http.Error(w, "bad creds", 401)
		return
	}
	loginMx.Lock()
	loginCounts[ip] = 0
	loginMx.Unlock()
	tkn := genID(18)
	expiry := time.Now().Add(tokenTTL)
	H.Mx.Lock()
	H.Tokens[tkn] = tokenInfo{Username: req.Username, Expiry: expiry}
	u.Token = tkn
	H.Mx.Unlock()
	json.NewEncoder(w).Encode(map[string]string{"token": tkn})
}

func authUser(r *http.Request) *user {
	a := r.Header.Get("Authorization")
	if a == "" {
		return nil
	}
	parts := strings.SplitN(a, " ", 2)
	if len(parts) != 2 {
		return nil
	}
	tkn := parts[1]
	H.Mx.Lock()
	ti, ok := H.Tokens[tkn]
	if !ok {
		H.Mx.Unlock()
		return nil
	}
	if time.Now().After(ti.Expiry) {
		delete(H.Tokens, tkn)
		H.Mx.Unlock()
		return nil
	}
	u, ok := H.Users[ti.Username]
	H.Mx.Unlock()
	if !ok {
		return nil
	}
	return u
}

func uploadHandler(w http.ResponseWriter, r *http.Request) {
	u := authUser(r)
	if u == nil {
		http.Error(w, "unauth", 401)
		return
	}
	r.ParseMultipartForm(32 << 20)
	file, header, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "bad", 400)
		return
	}
	defer file.Close()
	if header.Size > maxUploadSize {
		http.Error(w, "file too large", 413)
		return
	}
	buf := make([]byte, 512)
	n, _ := file.Read(buf)
	file.Seek(0, io.SeekStart)
	ct := http.DetectContentType(buf[:n])
	if !(strings.HasPrefix(ct, "image/") || strings.HasPrefix(ct, "text/") || ct == "application/pdf") {
		http.Error(w, "invalid file type", 415)
		return
	}
	url, err := saveUpload(file, header)
	if err != nil {
		http.Error(w, "err", 500)
		return
	}
	json.NewEncoder(w).Encode(map[string]string{"url": url})
}

func makeRoom(w http.ResponseWriter, r *http.Request) {
	u := authUser(r)
	if u == nil {
		http.Error(w, "unauth", 401)
		return
	}
	var req struct{ Name string }
	json.NewDecoder(r.Body).Decode(&req)
	if req.Name == "" {
		http.Error(w, "bad", 400)
		return
	}
	H.Mx.Lock()
	if _, ok := H.Rooms[req.Name]; !ok {
		H.Rooms[req.Name] = &room{Name: req.Name, Members: make(map[string]bool)}
	}
	H.Mx.Unlock()
	json.NewEncoder(w).Encode(map[string]string{"ok": "1"})
}

func listRooms(w http.ResponseWriter, r *http.Request) {
	H.Mx.Lock()
	defer H.Mx.Unlock()
	out := make([]map[string]interface{}, 0, len(H.Rooms))
	for k, v := range H.Rooms {
		out = append(out, map[string]interface{}{"name": k, "count": len(v.Messages)})
	}
	json.NewEncoder(w).Encode(out)
}

func postRoomMessage(w http.ResponseWriter, r *http.Request) {
	u := authUser(r)
	if u == nil {
		http.Error(w, "unauth", 401)
		return
	}
	var req message
	json.NewDecoder(r.Body).Decode(&req)
	if req.Room == "" || req.Text == "" || len(req.Text) > 4000 {
		http.Error(w, "bad", 400)
		return
	}
	req.ID = genID(10)
	req.Sender = u.Username
	req.Timestamp = time.Now().Unix()
	H.Mx.Lock()
	rm, ok := H.Rooms[req.Room]
	if !ok {
		rm = &room{Name: req.Room, Members: make(map[string]bool)}
		H.Rooms[req.Room] = rm
	}
	rm.Mx.Lock()
	rm.Messages = append(rm.Messages, &req)
	rm.Members[u.Username] = true
	rm.Mx.Unlock()
	H.Mx.Unlock()
	payload, _ := json.Marshal(map[string]interface{}{"type": "message", "data": req})
	broadcastToRoom(req.Room, payload)
	json.NewEncoder(w).Encode(req)
}

func broadcastToRoom(name string, payload []byte) {
	H.Mx.Lock()
	rm, ok := H.Rooms[name]
	H.Mx.Unlock()
	if !ok {
		return
	}
	rm.Mx.Lock()
	members := make([]string, 0, len(rm.Members))
	for m := range rm.Members {
		members = append(members, m)
	}
	rm.Mx.Unlock()
	conns := make([]*websocket.Conn, 0, len(members))
	H.Mx.Lock()
	for _, m := range members {
		if u, ok := H.Users[m]; ok && u.Conn != nil {
			conns = append(conns, u.Conn)
		}
	}
	H.Mx.Unlock()
	for _, c := range conns {
		c.WriteMessage(websocket.TextMessage, payload)
	}
}

func searchHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if q == "" {
		json.NewEncoder(w).Encode([]interface{}{})
		return
	}
	res := []message{}
	H.Mx.Lock()
	for _, rm := range H.Rooms {
		rm.Mx.Lock()
		for _, m := range rm.Messages {
			if strings.Contains(strings.ToLower(m.Text), strings.ToLower(q)) {
				res = append(res, *m)
			}
		}
		rm.Mx.Unlock()
	}
	H.Mx.Unlock()
	json.NewEncoder(w).Encode(res)
}

func userPubKey(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(r.URL.Path, "/")
	if len(parts) < 4 {
		http.Error(w, "bad", 400)
		return
	}
	name := parts[3]
	H.Mx.Lock()
	u, ok := H.Users[name]
	H.Mx.Unlock()
	if !ok {
		http.Error(w, "no user", 404)
		return
	}
	json.NewEncoder(w).Encode(map[string]string{"pubkey": u.PubKey})
}
func roomMessagesHandler(w http.ResponseWriter, r *http.Request) {
	if authUser(r) == nil {
		http.Error(w, "unauth", 401)
		return
	}
	parts := strings.Split(r.URL.Path, "/")
	if len(parts) < 4 {
		http.Error(w, "bad", 400)
		return
	}
	name := parts[3]
	if len(parts) >= 5 && parts[4] == "messages" {
		H.Mx.Lock()
		rm, ok := H.Rooms[name]
		H.Mx.Unlock()
		if !ok {
			json.NewEncoder(w).Encode([]message{})
			return
		}
		rm.Mx.Lock()
		copyMsgs := make([]message, len(rm.Messages))
		for i, m := range rm.Messages {
			copyMsgs[i] = *m
		}
		rm.Mx.Unlock()
		json.NewEncoder(w).Encode(copyMsgs)
		return
	}
	http.NotFound(w, r)
}
func listUsers(w http.ResponseWriter, r *http.Request) {
	if authUser(r) == nil {
		http.Error(w, "unauth", 401)
		return
	}
	H.Mx.Lock()
	defer H.Mx.Unlock()
	out := make([]map[string]interface{}, 0, len(H.Users))
	for _, u := range H.Users {
		out = append(out, map[string]interface{}{"username": u.Username, "online": u.Online})
	}
	json.NewEncoder(w).Encode(out)
}

func wsHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("token")
	if q == "" {
		http.Error(w, "no token", 401)
		return
	}
	H.Mx.Lock()
	ti, ok := H.Tokens[q]
	if !ok || time.Now().After(ti.Expiry) {
		if ok {
			delete(H.Tokens, q)
		}
		H.Mx.Unlock()
		http.Error(w, "bad token", 401)
		return
	}
	u := H.Users[ti.Username]
	H.Mx.Unlock()
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	conn.SetReadLimit(512000)
	conn.SetPongHandler(func(string) error {
		u.Last = time.Now()
		return nil
	})
	u.Conn = conn
	u.Online = true
	u.Last = time.Now()
	go func(c *websocket.Conn, usr *user) {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			c.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := c.WriteMessage(websocket.PingMessage, nil); err != nil {
				c.Close()
				return
			}
		}
	}(conn, u)
	go reader(u)
}

func reader(u *user) {
	defer func() {
		if u.Conn != nil {
			u.Conn.Close()
		}
		u.Online = false
	}()
	for {
		_, p, err := u.Conn.ReadMessage()
		if err != nil {
			return
		}
		var ev struct{ Type string; Data json.RawMessage }
		json.Unmarshal(p, &ev)
		switch ev.Type {
		case "join":
			var d struct{ Room string }
			json.Unmarshal(ev.Data, &d)
			H.Mx.Lock()
			rm, ok := H.Rooms[d.Room]
			if !ok {
				rm = &room{Name: d.Room, Members: make(map[string]bool)}
				H.Rooms[d.Room] = rm
			}
			rm.Mx.Lock()
			rm.Members[u.Username] = true
			rm.Mx.Unlock()
			H.Mx.Unlock()
		case "signal":
			var s struct{ To string; Signal json.RawMessage }
			json.Unmarshal(ev.Data, &s)
			H.Mx.Lock()
			t, ok := H.Users[s.To]
			H.Mx.Unlock()
			if ok && t.Conn != nil {
				msg, _ := json.Marshal(map[string]interface{}{"type": "signal", "from": u.Username, "signal": s.Signal})
				t.Conn.WriteMessage(websocket.TextMessage, msg)
			}
		case "presence":
			var p struct{ Status string }
			json.Unmarshal(ev.Data, &p)
			notifyAll(map[string]interface{}{"type": "presence", "user": u.Username, "status": p.Status})
		}
	}
}

func notifyAll(v interface{}) {
	b, _ := json.Marshal(v)
	H.Mx.Lock()
	for _, u := range H.Users {
		if u.Conn != nil {
			u.Conn.WriteMessage(websocket.TextMessage, b)
		}
	}
	H.Mx.Unlock()
}

func uploadsHandler(w http.ResponseWriter, r *http.Request) {
	fs := http.FileServer(http.Dir("uploads"))
	http.StripPrefix("/uploads/", fs).ServeHTTP(w, r)
}

func main() {
	host := os.Getenv("ALKALYNE_ADDR")
	if host == "" {
		host = "0.0.0.0:8080"
	}
	if v := os.Getenv("ALKALYNE_UPLOAD_DIR"); v != "" {
		uploadDir = v
	}
	if v := os.Getenv("ALKALYNE_TOKEN_TTL"); v != "" {
		if s, err := strconv.Atoi(v); err == nil {
			tokenTTL = time.Duration(s) * time.Second
		}
	}
	if v := os.Getenv("ALKALYNE_MAX_UPLOAD"); v != "" {
		if s, err := strconv.ParseInt(v, 10, 64); err == nil {
			maxUploadSize = s
		}
	}
	os.MkdirAll(uploadDir, 0700)
	http.HandleFunc("/api/register", register)
	http.HandleFunc("/api/login", login)
	http.HandleFunc("/api/upload", uploadHandler)
	http.HandleFunc("/api/rooms", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			listRooms(w, r)
			return
		}
		if r.Method == "POST" {
			makeRoom(w, r)
			return
		}
	})
	http.HandleFunc("/api/rooms/", roomMessagesHandler)
	http.HandleFunc("/api/message", postRoomMessage)
	http.HandleFunc("/api/search", searchHandler)
	http.HandleFunc("/api/user/", userPubKey)
	http.HandleFunc("/api/users", listUsers)
	http.HandleFunc("/ws", wsHandler)
	http.HandleFunc("/uploads/", uploadsHandler)
	fs := http.FileServer(http.Dir("web"))
	http.Handle("/", fs)
	ln, _ := net.Listen("tcp", host)
	fmt.Println("Alkalyne running on:", ln.Addr().String())
	http.Serve(ln, nil)
}
