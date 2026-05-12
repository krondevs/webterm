package main

import (
	"archive/zip"
	"crypto/rand"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/creack/pty"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/joho/godotenv"
	"golang.org/x/crypto/bcrypt"
)

//go:embed index.html
var embeddedFS embed.FS

// ─── Config ────────────────────────────────────────────────────────────────────

var (
	cfgUsername string
	cfgPassword string
)

const (
	PORT          = ":8080"
	MAX_UPLOAD_MB = 4096

	RATE_MAX     = 5
	RATE_WINDOW  = 1 * time.Minute
	RATE_CLEANUP = 5 * time.Minute
)

// ─── Sesiones ──────────────────────────────────────────────────────────────────

type Session struct {
	Username  string
	ExpiresAt time.Time
	CWD       string
}

var (
	sessions   = make(map[string]*Session)
	sessionsMu sync.RWMutex
)

func generateToken() string {
	f, err := os.Open("/dev/urandom")
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	b := make([]byte, 32)
	f.Read(b)
	return fmt.Sprintf("%x", b)
}

func HashPassword(password string) (string, error) {
	// Genera el hash con un costo de 12 (recomendado para producción)
	hashedBytes, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return "", err
	}

	return string(hashedBytes), nil
}

// ValidatePassword valida si una contraseña coincide con su hash
func ValidatePassword(password, hashedPassword string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(hashedPassword), []byte(password))
	return err == nil
}

func createSession(username string) string {
	token := generateToken()
	cwd, _ := os.Getwd()
	sessionsMu.Lock()
	sessions[token] = &Session{
		Username:  username,
		ExpiresAt: time.Now().Add(1 * time.Hour),
		CWD:       cwd,
	}
	sessionsMu.Unlock()
	return token
}

func getSession(token string) (*Session, bool) {
	sessionsMu.RLock()
	defer sessionsMu.RUnlock()
	s, ok := sessions[token]
	if !ok || time.Now().After(s.ExpiresAt) {
		return nil, false
	}
	return s, true
}

func updateSessionCWD(token, cwd string) {
	sessionsMu.Lock()
	if s, ok := sessions[token]; ok {
		s.CWD = cwd
	}
	sessionsMu.Unlock()
}

func deleteSession(token string) {
	sessionsMu.Lock()
	delete(sessions, token)
	sessionsMu.Unlock()
}

// ─── WebSocket ─────────────────────────────────────────────────────────────────

var ansiRegexp = regexp.MustCompile(
	`\x1B(?:\[[0-9;?]*[A-Za-z]|\].*?(?:\x07|\x1B\\))`,
)

func stripANSI(s string) string {
	return ansiRegexp.ReplaceAllString(s, "")
}

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool {
		origin := r.Header.Get("Origin")
		if origin == "" {
			return true
		}
		u, err := url.Parse(origin)
		if err != nil {
			return false
		}
		return u.Host == r.Host
	},
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
}

type WSMessage struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
	Cols    uint16 `json:"cols,omitempty"`
	Rows    uint16 `json:"rows,omitempty"`
}

// ─── File Info ──────────────────────────────────────────────────────────────────

type FileInfo struct {
	Name    string `json:"name"`
	IsDir   bool   `json:"is_dir"`
	Size    int64  `json:"size"`
	ModTime string `json:"mod_time"`
	Mode    string `json:"mode"`
}

// ─── Rate Limiter ───────────────────────────────────────────────────────────────

type RateLimiter struct {
	mu       sync.Mutex
	attempts map[string][]time.Time
}

var loginLimiter = &RateLimiter{
	attempts: make(map[string][]time.Time),
}

func (rl *RateLimiter) allow(ip string) (bool, time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	windowStart := now.Add(-RATE_WINDOW)

	entries := rl.attempts[ip]
	filtered := entries[:0]
	for _, t := range entries {
		if t.After(windowStart) {
			filtered = append(filtered, t)
		}
	}

	if len(filtered) >= RATE_MAX {
		oldest := filtered[0]
		retryAfter := RATE_WINDOW - now.Sub(oldest)
		rl.attempts[ip] = filtered
		return false, retryAfter
	}

	filtered = append(filtered, now)
	rl.attempts[ip] = filtered
	return true, 0
}

func (rl *RateLimiter) cleanup() {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	windowStart := now.Add(-RATE_WINDOW)

	for ip, entries := range rl.attempts {
		filtered := entries[:0]
		for _, t := range entries {
			if t.After(windowStart) {
				filtered = append(filtered, t)
			}
		}
		if len(filtered) == 0 {
			delete(rl.attempts, ip)
		} else {
			rl.attempts[ip] = filtered
		}
	}
}

func rateLimitMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		ip := c.RemoteIP()
		ok, retryAfter := loginLimiter.allow(ip)
		if !ok {
			seconds := int(retryAfter.Seconds()) + 1
			c.Header("Retry-After", fmt.Sprintf("%d", seconds))
			c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{
				"error":       "Demasiados intentos. Intenta de nuevo en %d segundos.",
				"retry_after": seconds,
			})
			return
		}
		c.Next()
	}
}

// ─── Middleware ─────────────────────────────────────────────────────────────────

func authMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		token, err := c.Cookie("session")
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": "Token inválido o expirado",
			})
			return
		}
		if _, ok := getSession(token); !ok {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": "Token inválido o expirado",
			})
			return
		}
		c.Set("token", token)
		c.Next()
	}
}

// ─── Auth handlers ──────────────────────────────────────────────────────────────

func handleLogin(c *gin.Context) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Datos inválidos"})
		return
	}
	if body.Username != cfgUsername || body.Password != cfgPassword {
		fmt.Println(body, cfgPassword)
		time.Sleep(500 * time.Millisecond)
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": "Credenciales incorrectas",
		})
		return
	}
	token := createSession(body.Username)
	cwd, _ := os.Getwd()
	c.SetCookie(
		"session",                    // nombre
		token,                        // valor
		int(1*time.Hour/time.Second), // maxAge
		"/",                          // path
		"",                           // domain (vacío = mismo dominio)
		true,                         // secure (solo HTTPS)
		true,                         // httpOnly — JS no puede leerla
	)
	c.JSON(http.StatusOK, gin.H{
		"token":   token[:10],
		"cwd":     cwd,
		"message": "Autenticado correctamente",
	})
}

func handleLogout(c *gin.Context) {
	token, _ := c.Get("token")
	deleteSession(token.(string))
	c.JSON(http.StatusOK, gin.H{"message": "Sesión cerrada"})
}

// ─── File Manager handlers ──────────────────────────────────────────────────────

func handleListFiles(c *gin.Context) {
	token, _ := c.Get("token")
	session, _ := getSession(token.(string))

	reqPath := c.Query("path")
	if reqPath == "" {
		reqPath = session.CWD
	}

	absPath, err := filepath.Abs(reqPath)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Ruta inválida"})
		return
	}

	entries, err := os.ReadDir(absPath)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": fmt.Sprintf("No se puede leer: %v", err),
		})
		return
	}

	files := make([]FileInfo, 0, len(entries))
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			continue
		}
		files = append(files, FileInfo{
			Name:    entry.Name(),
			IsDir:   entry.IsDir(),
			Size:    info.Size(),
			ModTime: info.ModTime().Format("2006-01-02 15:04:05"),
			Mode:    info.Mode().String(),
		})
	}

	sort.Slice(files, func(i, j int) bool {
		if files[i].IsDir != files[j].IsDir {
			return files[i].IsDir
		}
		return strings.ToLower(files[i].Name) <
			strings.ToLower(files[j].Name)
	})

	c.JSON(http.StatusOK, gin.H{"path": absPath, "files": files})
}

func handleDownloadFile(c *gin.Context) {
	reqPath := c.Query("path")
	if reqPath == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Ruta requerida"})
		return
	}

	absPath, err := filepath.Abs(reqPath)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Ruta inválida"})
		return
	}

	info, err := os.Stat(absPath)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "No encontrado"})
		return
	}

	if info.IsDir() {
		c.Header(
			"Content-Disposition",
			fmt.Sprintf(`attachment; filename="%s.zip"`,
				filepath.Base(absPath)),
		)
		c.Header("Content-Type", "application/zip")
		zw := zip.NewWriter(c.Writer)
		defer zw.Close()

		filepath.Walk(absPath, func(
			path string, fi os.FileInfo, err error,
		) error {
			if err != nil {
				return nil
			}
			rel, _ := filepath.Rel(filepath.Dir(absPath), path)
			if fi.IsDir() {
				zw.Create(rel + "/")
				return nil
			}
			w, err := zw.Create(rel)
			if err != nil {
				return nil
			}
			f, err := os.Open(path)
			if err != nil {
				return nil
			}
			defer f.Close()
			io.Copy(w, f)
			return nil
		})
		return
	}

	c.Header(
		"Content-Disposition",
		fmt.Sprintf(`attachment; filename="%s"`, filepath.Base(absPath)),
	)
	c.File(absPath)
}

func handleUploadFile(c *gin.Context) {
	token, _ := c.Get("token")
	session, _ := getSession(token.(string))

	targetPath := c.Query("path")
	if targetPath == "" {
		targetPath = session.CWD
	}

	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Ruta inválida"})
		return
	}

	info, err := os.Stat(absTarget)
	if err != nil || !info.IsDir() {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "Directorio destino inválido",
		})
		return
	}

	c.Request.Body = http.MaxBytesReader(
		c.Writer, c.Request.Body, MAX_UPLOAD_MB*1024*1024,
	)

	form, err := c.MultipartForm()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": fmt.Sprintf("Error en form: %v", err),
		})
		return
	}

	uploaded := []string{}
	for _, fh := range form.File["files"] {
		safeName := filepath.Base(fh.Filename)
		destPath := filepath.Join(absTarget, safeName)

		src, err := fh.Open()
		if err != nil {
			continue
		}
		dst, err := os.Create(destPath)
		if err != nil {
			src.Close()
			continue
		}
		io.Copy(dst, src)
		src.Close()
		dst.Close()
		uploaded = append(uploaded, safeName)
	}

	c.JSON(http.StatusOK, gin.H{
		"uploaded": uploaded,
		"count":    len(uploaded),
		"path":     absTarget,
	})
}

func handleDeleteFile(c *gin.Context) {
	reqPath := c.Query("path")
	if reqPath == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Ruta requerida"})
		return
	}
	absPath, err := filepath.Abs(reqPath)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Ruta inválida"})
		return
	}
	if err := os.RemoveAll(absPath); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": fmt.Sprintf("Error eliminando: %v", err),
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "Eliminado"})
}

// ─── WebSocket Terminal con PTY ─────────────────────────────────────────────────

func handleTerminal(c *gin.Context) {
	token, err := c.Cookie("session")
	session, ok := getSession(token)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No autorizado"})
		return
	}

	conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		log.Printf("Error upgrade WS: %v", err)
		return
	}
	defer conn.Close()

	// Mutex para escrituras al WebSocket
	var wsMu sync.Mutex
	sendWS := func(msg WSMessage) error {
		wsMu.Lock()
		defer wsMu.Unlock()
		return conn.WriteJSON(msg)
	}

	// Detectar shell
	shell := "sh"
	for _, sh := range []string{"bash", "zsh", "fish", "sh"} {
		if p, err := exec.LookPath(sh); err == nil {
			shell = p
			break
		}
	}

	// Preparar comando — SIN flag -i, la PTY ya provee interactividad
	cmd := exec.Command(shell)
	cmd.Env = append(os.Environ(),
		"TERM=xterm-256color",
		"COLORTERM=truecolor",
	)
	cmd.Dir = session.CWD

	// Crear PTY
	ptmx, err := pty.Start(cmd)
	if err != nil {
		log.Printf("Error iniciando PTY: %v", err)
		sendWS(WSMessage{
			Type:    "error",
			Payload: fmt.Sprintf("Error iniciando shell: %v", err),
		})
		return
	}
	defer func() {
		ptmx.Close()
		cmd.Process.Kill()
	}()

	// Tamaño inicial de la PTY
	pty.Setsize(ptmx, &pty.Winsize{Rows: 24, Cols: 80})

	log.Printf("Shell PTY iniciada (pid=%d, shell=%s, cwd=%s)",
		cmd.Process.Pid, shell, session.CWD)

	done := make(chan struct{})

	// ── Goroutine: PTY → WebSocket (output) ────────────────────────────
	go func() {
		buf := make([]byte, 8192)
		for {
			n, err := ptmx.Read(buf)
			if n > 0 {
				output := stripANSI(string(buf[:n]))
				if output == "" {
					continue
				}
				if err2 := sendWS(WSMessage{
					Type:    "output",
					Payload: output,
				}); err2 != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
	}()

	// ── Goroutine: monitorear CWD via /proc ────────────────────────────
	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		lastCWD := session.CWD

		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				pidLink := fmt.Sprintf("/proc/%d/cwd",
					cmd.Process.Pid)
				resolved, err := filepath.EvalSymlinks(pidLink)
				if err != nil {
					continue
				}
				if resolved != lastCWD {
					lastCWD = resolved
					updateSessionCWD(token, resolved)
					sendWS(WSMessage{
						Type:    "cwd",
						Payload: resolved,
					})
				}
			}
		}
	}()

	// ── Goroutine: esperar fin del proceso ─────────────────────────────
	go func() {
		cmd.Wait()
		sendWS(WSMessage{Type: "exit", Payload: "Sesión finalizada"})
		close(done)
	}()

	// ── Loop principal: WebSocket → PTY (input) ────────────────────────
	for {
		select {
		case <-done:
			return
		default:
			_, raw, err := conn.ReadMessage()
			if err != nil {
				log.Printf("WS cerrado: %v", err)
				return
			}

			var msg WSMessage
			if err := json.Unmarshal(raw, &msg); err != nil {
				continue
			}

			switch msg.Type {
			case "input":
				ptmx.Write([]byte(msg.Payload))

			case "resize":
				// El cliente envía el nuevo tamaño del terminal
				cols := msg.Cols
				rows := msg.Rows
				if cols == 0 {
					cols = 80
				}
				if rows == 0 {
					rows = 24
				}
				pty.Setsize(ptmx, &pty.Winsize{
					Rows: rows,
					Cols: cols,
				})

			case "ping":
				sendWS(WSMessage{Type: "pong"})
			}
		}
	}
}

// ─── Main ───────────────────────────────────────────────────────────────────────

func randomAlphanumeric(n int) string {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+[]{}|;:,.<>?"
	b := make([]byte, n)
	rand.Read(b)
	for i := range b {
		b[i] = chars[int(b[i])%len(chars)]
	}

	return string(b)
}

func loadEnv() {
	if _, err := os.Stat(".env"); os.IsNotExist(err) {
		pass := randomAlphanumeric(32)
		content := fmt.Sprintf("ADMIN_USERNAME=admin\nADMIN_PASSWORD=%s\n", pass)
		if err := os.WriteFile(".env", []byte(content), 0600); err != nil {
			log.Fatalf("Error creando .env: %v", err)
		}
		log.Printf("🔑 .env creado — usuario: admin / contraseña: %s", pass)
	}

	_ = godotenv.Load()

	cfgUsername = os.Getenv("ADMIN_USERNAME")
	cfgPassword = os.Getenv("ADMIN_PASSWORD")

	if cfgUsername == "" {
		cfgUsername = "admin"
	}
	if cfgPassword == "" {
		log.Fatal("ADMIN_PASSWORD no está definida en .env")
	}
}

func main() {
	loadEnv()

	gin.SetMode(gin.ReleaseMode)
	r := gin.Default()
	r.MaxMultipartMemory = MAX_UPLOAD_MB << 20

	r.GET("/", func(c *gin.Context) {
		content, _ := embeddedFS.ReadFile("index.html")
		c.Data(http.StatusOK, "text/html; charset=utf-8", content)
	})
	r.POST("/api/login", rateLimitMiddleware(), handleLogin)

	// WebSocket
	r.GET("/ws/terminal", handleTerminal)

	// Rutas protegidas
	api := r.Group("/api")
	api.Use(authMiddleware())
	{
		api.POST("/logout", handleLogout)
		api.GET("/files/list", handleListFiles)
		api.GET("/files/download", handleDownloadFile)
		api.POST("/files/upload", handleUploadFile)
		api.DELETE("/files/delete", handleDeleteFile)
	}

	log.Printf("🚀 Web Terminal en http://localhost%s", PORT)

	go func() {
		for {
			time.Sleep(RATE_CLEANUP)
			loginLimiter.cleanup()
		}
	}()

	if err := r.Run(PORT); err != nil {
		log.Fatal(err)
	}
}
