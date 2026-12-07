package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed static/*
var staticFS embed.FS

type FileItem struct {
	Name       string `json:"name"`
	Size       int64  `json:"size"`
	ModifiedAt string `json:"modified_at"`
}

type FolderItem struct {
	Name       string `json:"name"`
	ModifiedAt string `json:"modified_at"`
}

type ShareLink struct {
	Token      string `json:"token"`
	Folder     string `json:"folder"`
	Permission string `json:"permission"` // "drop" | "edit" | "view"
	Label      string `json:"label"`
	CreatedAt  string `json:"created_at"`
}

type App struct {
	filesRoot     string
	sharesPath    string
	adminUser     string
	adminPass     string
	sessionSecret []byte
	maxUploadMB   int64

	mu     sync.RWMutex
	shares map[string]ShareLink
}

func main() {
	port := getEnv("PORT", "9200")
	dataDir := getEnv("DATA_DIR", "/data")
	adminUser := getEnv("ADMIN_USER", "admin")
	adminPass := getEnv("ADMIN_PASS", "admin")
	maxMB := int64(512)
	if v, err := strconv.ParseInt(getEnv("MAX_UPLOAD_MB", "512"), 10, 64); err == nil && v > 0 {
		maxMB = v
	}

	filesRoot := filepath.Join(dataDir, "files")
	if err := os.MkdirAll(filesRoot, 0o755); err != nil {
		log.Fatalf("failed to create files root: %v", err)
	}

	secret := make([]byte, 32)
	if envSecret := os.Getenv("SESSION_SECRET"); envSecret != "" {
		sum := sha256.Sum256([]byte(envSecret))
		secret = sum[:]
	} else if _, err := rand.Read(secret); err != nil {
		log.Fatalf("failed to generate session secret: %v", err)
	}

	app := &App{
		filesRoot:     filesRoot,
		sharesPath:    filepath.Join(dataDir, "shares.json"),
		adminUser:     adminUser,
		adminPass:     adminPass,
		sessionSecret: secret,
		maxUploadMB:   maxMB,
		shares:        make(map[string]ShareLink),
	}
	app.loadShares()

	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		log.Fatalf("failed to load static assets: %v", err)
	}
	sharePageBytes, err := fs.ReadFile(sub, "share.html")
	if err != nil {
		log.Fatalf("failed to load share.html: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", app.handleHealth)
	mux.HandleFunc("POST /api/login", app.handleLogin)
	mux.HandleFunc("POST /api/logout", app.handleLogout)
	mux.HandleFunc("GET /api/me", app.requireAdmin(app.handleMe))

	// Admin folder & file routes
	mux.HandleFunc("GET /api/items", app.requireAdmin(app.handleListItems))
	mux.HandleFunc("POST /api/folders", app.requireAdmin(app.handleCreateFolder))
	mux.HandleFunc("DELETE /api/folders", app.requireAdmin(app.handleDeleteFolder))
	mux.HandleFunc("POST /api/upload", app.requireAdmin(app.handleAdminUpload))
	mux.HandleFunc("GET /api/download", app.requireAdmin(app.handleAdminDownload))
	mux.HandleFunc("DELETE /api/files", app.requireAdmin(app.handleAdminDeleteFile))

	// Admin public-link management
	mux.HandleFunc("GET /api/shares", app.requireAdmin(app.handleListShares))
	mux.HandleFunc("POST /api/shares", app.requireAdmin(app.handleCreateShare))
	mux.HandleFunc("DELETE /api/shares", app.requireAdmin(app.handleDeleteShare))

	// Public share link UI & API
	mux.HandleFunc("GET /s/{token}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(sharePageBytes)
	})
	mux.HandleFunc("GET /api/public/{token}", app.handlePublicInfo)
	mux.HandleFunc("POST /api/public/{token}/upload", app.handlePublicUpload)
	mux.HandleFunc("GET /api/public/{token}/download", app.handlePublicDownload)
	mux.HandleFunc("DELETE /api/public/{token}/files", app.handlePublicDelete)

	mux.Handle("GET /", http.FileServer(http.FS(sub)))

	addr := ":" + port
	log.Printf("CloudDrive listening on %s (data=%s)", addr, dataDir)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatalf("server error: %v", err)
	}
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func (a *App) loadShares() {
	b, err := os.ReadFile(a.sharesPath)
	if err != nil {
		return
	}
	var list []ShareLink
	if err := json.Unmarshal(b, &list); err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, s := range list {
		a.shares[s.Token] = s
	}
}

func (a *App) saveSharesLocked() error {
	list := make([]ShareLink, 0, len(a.shares))
	for _, s := range a.shares {
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt > list[j].CreatedAt })
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(a.sharesPath, b, 0o600)
}

func (a *App) checkAdmin(user, pass string) bool {
	uOK := subtle.ConstantTimeCompare([]byte(a.adminUser), []byte(user)) == 1
	pOK := subtle.ConstantTimeCompare([]byte(a.adminPass), []byte(pass)) == 1
	return uOK && pOK
}

func (a *App) signToken(user string, exp int64) string {
	payload := user + "|" + strconv.FormatInt(exp, 10)
	mac := hmac.New(sha256.New, a.sessionSecret)
	mac.Write([]byte(payload))
	sig := hex.EncodeToString(mac.Sum(nil))
	return base64.RawURLEncoding.EncodeToString([]byte(payload + "|" + sig))
}

func (a *App) verifyToken(token string) (string, bool) {
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return "", false
	}
	parts := strings.Split(string(decoded), "|")
	if len(parts) != 3 {
		return "", false
	}
	user, expStr, sig := parts[0], parts[1], parts[2]
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || time.Now().Unix() > exp || user != a.adminUser {
		return "", false
	}
	mac := hmac.New(sha256.New, a.sessionSecret)
	mac.Write([]byte(user + "|" + expStr))
	expected := hex.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(sig), []byte(expected)) != 1 {
		return "", false
	}
	return user, true
}

func (a *App) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if user, pass, ok := r.BasicAuth(); ok {
			if a.checkAdmin(user, pass) {
				next(w, r)
				return
			}
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		if c, err := r.Cookie("clouddrive_session"); err == nil {
			if _, ok := a.verifyToken(c.Value); ok {
				next(w, r)
				return
			}
		}
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
	}
}

func sanitizeRelPath(rel string) (string, error) {
	rel = strings.TrimSpace(strings.ReplaceAll(rel, "\\", "/"))
	rel = strings.Trim(rel, "/")
	if rel == "" {
		return "", nil
	}
	parts := strings.Split(rel, "/")
	clean := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || p == "." || p == ".." || strings.Contains(p, "\x00") {
			return "", errors.New("invalid path")
		}
		clean = append(clean, p)
	}
	return strings.Join(clean, "/"), nil
}

func sanitizeName(name string) (string, error) {
	name = strings.TrimSpace(strings.ReplaceAll(name, "\\", "/"))
	base := filepath.Base(name)
	if base == "" || base == "." || base == ".." || strings.Contains(base, "/") || strings.Contains(base, "\x00") {
		return "", errors.New("invalid name")
	}
	return base, nil
}

func (a *App) resolveFolder(rel string) (string, string, error) {
	clean, err := sanitizeRelPath(rel)
	if err != nil {
		return "", "", err
	}
	if clean == "" {
		return a.filesRoot, "", nil
	}
	return filepath.Join(a.filesRoot, filepath.FromSlash(clean)), clean, nil
}

func (a *App) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	if !a.checkAdmin(body.Username, body.Password) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid username or password"})
		return
	}
	exp := time.Now().Add(24 * time.Hour).Unix()
	http.SetCookie(w, &http.Cookie{
		Name:     "clouddrive_session",
		Value:    a.signToken(body.Username, exp),
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   86400,
	})
	writeJSON(w, http.StatusOK, map[string]string{"username": body.Username})
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     "clouddrive_session",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged out"})
}

func (a *App) handleMe(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"username": a.adminUser})
}

func listDirItems(dir string) ([]FolderItem, []FileItem, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	folders := make([]FolderItem, 0)
	files := make([]FileItem, 0)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		mod := info.ModTime().UTC().Format(time.RFC3339)
		if e.IsDir() {
			folders = append(folders, FolderItem{Name: e.Name(), ModifiedAt: mod})
		} else {
			files = append(files, FileItem{Name: e.Name(), Size: info.Size(), ModifiedAt: mod})
		}
	}
	sort.Slice(folders, func(i, j int) bool { return strings.ToLower(folders[i].Name) < strings.ToLower(folders[j].Name) })
	sort.Slice(files, func(i, j int) bool { return files[i].ModifiedAt > files[j].ModifiedAt })
	return folders, files, nil
}

func (a *App) handleListItems(w http.ResponseWriter, r *http.Request) {
	absDir, clean, err := a.resolveFolder(r.URL.Query().Get("path"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid path"})
		return
	}
	folders, files, err := listDirItems(absDir)
	if err != nil {
		if os.IsNotExist(err) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "folder not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list folder"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"path":    clean,
		"folders": folders,
		"files":   files,
	})
}

func (a *App) handleCreateFolder(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path string `json:"path"`
		Name string `json:"name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	folderName, err := sanitizeName(body.Name)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid folder name"})
		return
	}
	parentAbs, parentClean, err := a.resolveFolder(body.Path)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid parent path"})
		return
	}
	target := filepath.Join(parentAbs, folderName)
	if err := os.MkdirAll(target, 0o755); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create folder"})
		return
	}
	createdPath := folderName
	if parentClean != "" {
		createdPath = parentClean + "/" + folderName
	}
	writeJSON(w, http.StatusCreated, map[string]string{"path": createdPath, "name": folderName})
}

func (a *App) handleDeleteFolder(w http.ResponseWriter, r *http.Request) {
	absDir, clean, err := a.resolveFolder(r.URL.Query().Get("path"))
	if err != nil || clean == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid folder path"})
		return
	}
	if err := os.RemoveAll(absDir); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to delete folder"})
		return
	}
	a.mu.Lock()
	for tok, s := range a.shares {
		if s.Folder == clean || strings.HasPrefix(s.Folder, clean+"/") {
			delete(a.shares, tok)
		}
	}
	_ = a.saveSharesLocked()
	a.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"deleted": clean})
}

func (a *App) saveUploadedFiles(w http.ResponseWriter, r *http.Request, destDir string) ([]FileItem, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, a.maxUploadMB<<20)
	reader, err := r.MultipartReader()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expected multipart/form-data"})
		return nil, false
	}

	uploaded := make([]FileItem, 0)
	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "upload failed or exceeds limit"})
			return nil, false
		}
		if part.FileName() == "" {
			_ = part.Close()
			continue
		}
		safeName, err := sanitizeName(part.FileName())
		if err != nil {
			_ = part.Close()
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid filename"})
			return nil, false
		}
		tmpFile, err := os.CreateTemp(destDir, ".tmp-*")
		if err != nil {
			_ = part.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create temp file"})
			return nil, false
		}
		tmpPath := tmpFile.Name()
		written, copyErr := io.Copy(tmpFile, part)
		closeErr := tmpFile.Close()
		_ = part.Close()
		if copyErr != nil || closeErr != nil {
			_ = os.Remove(tmpPath)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to write file"})
			return nil, false
		}
		if err := os.Rename(tmpPath, filepath.Join(destDir, safeName)); err != nil {
			_ = os.Remove(tmpPath)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to save file"})
			return nil, false
		}
		uploaded = append(uploaded, FileItem{
			Name:       safeName,
			Size:       written,
			ModifiedAt: time.Now().UTC().Format(time.RFC3339),
		})
	}
	if len(uploaded) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no file provided"})
		return nil, false
	}
	return uploaded, true
}

func serveDownload(w http.ResponseWriter, r *http.Request, dir, rawFile string) {
	safeName, err := sanitizeName(rawFile)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid filename"})
		return
	}
	f, err := os.Open(filepath.Join(dir, safeName))
	if err != nil {
		if os.IsNotExist(err) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "file not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to open file"})
		return
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || stat.IsDir() {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "file not found"})
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+safeName+`"`)
	http.ServeContent(w, r, safeName, stat.ModTime(), f)
}

func (a *App) handleAdminUpload(w http.ResponseWriter, r *http.Request) {
	absDir, _, err := a.resolveFolder(r.URL.Query().Get("path"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid path"})
		return
	}
	if err := os.MkdirAll(absDir, 0o755); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "storage unavailable"})
		return
	}
	if uploaded, ok := a.saveUploadedFiles(w, r, absDir); ok {
		writeJSON(w, http.StatusCreated, map[string]any{"uploaded": uploaded})
	}
}

func (a *App) handleAdminDownload(w http.ResponseWriter, r *http.Request) {
	absDir, _, err := a.resolveFolder(r.URL.Query().Get("path"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid path"})
		return
	}
	serveDownload(w, r, absDir, r.URL.Query().Get("file"))
}

func (a *App) handleAdminDeleteFile(w http.ResponseWriter, r *http.Request) {
	absDir, _, err := a.resolveFolder(r.URL.Query().Get("path"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid path"})
		return
	}
	safeName, err := sanitizeName(r.URL.Query().Get("file"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid filename"})
		return
	}
	if err := os.Remove(filepath.Join(absDir, safeName)); err != nil {
		if os.IsNotExist(err) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "file not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to delete file"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"deleted": safeName})
}

func (a *App) handleListShares(w http.ResponseWriter, r *http.Request) {
	filterPath, err := sanitizeRelPath(r.URL.Query().Get("path"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid path"})
		return
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make([]ShareLink, 0)
	for _, s := range a.shares {
		if filterPath == "" || s.Folder == filterPath {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	writeJSON(w, http.StatusOK, map[string]any{"shares": out})
}

func (a *App) handleCreateShare(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path       string `json:"path"`
		Permission string `json:"permission"` // "drop" | "edit" | "view"
		Label      string `json:"label"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	absDir, clean, err := a.resolveFolder(body.Path)
	if err != nil || clean == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "select a valid folder to share"})
		return
	}
	if stat, err := os.Stat(absDir); err != nil || !stat.IsDir() {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "folder does not exist"})
		return
	}
	perm := strings.ToLower(strings.TrimSpace(body.Permission))
	if perm != "drop" && perm != "edit" && perm != "view" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "permission must be drop, edit, or view"})
		return
	}

	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "token generation failed"})
		return
	}
	token := hex.EncodeToString(raw)
	link := ShareLink{
		Token:      token,
		Folder:     clean,
		Permission: perm,
		Label:      strings.TrimSpace(body.Label),
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
	}

	a.mu.Lock()
	a.shares[token] = link
	err = a.saveSharesLocked()
	a.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to save share"})
		return
	}
	writeJSON(w, http.StatusCreated, link)
}

func (a *App) handleDeleteShare(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	if token == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "token required"})
		return
	}
	a.mu.Lock()
	_, ok := a.shares[token]
	if ok {
		delete(a.shares, token)
		_ = a.saveSharesLocked()
	}
	a.mu.Unlock()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "share not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"deleted": token})
}

func (a *App) lookupShare(token string) (ShareLink, string, bool) {
	a.mu.RLock()
	s, ok := a.shares[token]
	a.mu.RUnlock()
	if !ok {
		return ShareLink{}, "", false
	}
	absDir, _, err := a.resolveFolder(s.Folder)
	if err != nil {
		return ShareLink{}, "", false
	}
	if stat, err := os.Stat(absDir); err != nil || !stat.IsDir() {
		return ShareLink{}, "", false
	}
	return s, absDir, true
}

func (a *App) handlePublicInfo(w http.ResponseWriter, r *http.Request) {
	s, absDir, ok := a.lookupShare(r.PathValue("token"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "public link not found or expired"})
		return
	}
	resp := map[string]any{
		"folder":     filepath.Base(s.Folder),
		"permission": s.Permission,
		"label":      s.Label,
	}
	if s.Permission == "edit" || s.Permission == "view" {
		_, files, err := listDirItems(absDir)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to read folder"})
			return
		}
		resp["files"] = files
	} else {
		resp["files"] = []FileItem{}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) handlePublicUpload(w http.ResponseWriter, r *http.Request) {
	s, absDir, ok := a.lookupShare(r.PathValue("token"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "public link not found"})
		return
	}
	if s.Permission != "drop" && s.Permission != "edit" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "uploads are disabled for this link"})
		return
	}
	if uploaded, ok := a.saveUploadedFiles(w, r, absDir); ok {
		writeJSON(w, http.StatusCreated, map[string]any{"uploaded": uploaded})
	}
}

func (a *App) handlePublicDownload(w http.ResponseWriter, r *http.Request) {
	s, absDir, ok := a.lookupShare(r.PathValue("token"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "public link not found"})
		return
	}
	if s.Permission != "edit" && s.Permission != "view" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "downloads are disabled on this File Drop link"})
		return
	}
	serveDownload(w, r, absDir, r.URL.Query().Get("file"))
}

func (a *App) handlePublicDelete(w http.ResponseWriter, r *http.Request) {
	s, absDir, ok := a.lookupShare(r.PathValue("token"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "public link not found"})
		return
	}
	if s.Permission != "edit" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "delete requires Upload & Edit permission"})
		return
	}
	safeName, err := sanitizeName(r.URL.Query().Get("file"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid filename"})
		return
	}
	if err := os.Remove(filepath.Join(absDir, safeName)); err != nil {
		if os.IsNotExist(err) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "file not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to delete file"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"deleted": safeName})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
