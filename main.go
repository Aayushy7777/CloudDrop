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
	Token          string `json:"token"`
	Storage        string `json:"storage"`    // "local" | "sharepoint"
	Folder         string `json:"folder"`     // relative folder path
	Permission     string `json:"permission"` // "drop" | "edit" | "view"
	Label          string `json:"label"`
	ClientUser     string `json:"client_user,omitempty"`
	ClientPassHash string `json:"client_pass_hash,omitempty"`
	SPDriveID      string `json:"sp_drive_id,omitempty"`
	SPRootFolderID string `json:"sp_root_folder_id,omitempty"`
	CreatedAt      string `json:"created_at"`
}

type loginAttempt struct {
	fails   int
	resetAt time.Time
}

type App struct {
	filesRoot     string
	sharesPath    string
	spConfigPath  string
	adminUser     string
	adminPass     string
	sessionSecret []byte
	maxUploadMB   int64
	sp            *SharePointClient

	mu       sync.RWMutex
	shares   map[string]ShareLink
	rateMu   sync.Mutex
	attempts map[string]loginAttempt
}

func main() {
	port := getEnv("PORT", "9200")
	dataDir := strings.TrimSpace(os.Getenv("DATA_DIR"))
	if dataDir == "" {
		if os.Getenv("VERCEL") != "" {
			dataDir = filepath.Join(os.TempDir(), "clouddrive-data")
		} else {
			dataDir = "/data"
			if err := os.MkdirAll(dataDir, 0o755); err != nil {
				dataDir = filepath.Join(os.TempDir(), "clouddrive-data")
			}
		}
	}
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

	spCfg := SharePointConfig{
		TenantID:     strings.TrimSpace(os.Getenv("SP_TENANT_ID")),
		ClientID:     strings.TrimSpace(os.Getenv("SP_CLIENT_ID")),
		ClientSecret: strings.TrimSpace(os.Getenv("SP_CLIENT_SECRET")),
		DriveID:      strings.TrimSpace(os.Getenv("SP_DRIVE_ID")),
		RootFolderID: strings.TrimSpace(os.Getenv("SP_ROOT_FOLDER_ID")),
	}
	spConfigPath := filepath.Join(dataDir, "sp_config.json")
	if b, err := os.ReadFile(spConfigPath); err == nil {
		var saved SharePointConfig
		if json.Unmarshal(b, &saved) == nil && saved.DriveID != "" {
			if saved.ClientSecret == "" {
				saved.ClientSecret = spCfg.ClientSecret
			}
			spCfg = saved
		}
	}

	var secret []byte
	if envSecret := os.Getenv("SESSION_SECRET"); envSecret != "" {
		sum := sha256.Sum256([]byte(envSecret))
		secret = sum[:]
	} else {
		// Deterministic across serverless instances when env vars are consistent
		seed := adminUser + ":" + adminPass + ":" + spCfg.ClientSecret + ":" + os.Getenv("VERCEL_PROJECT_ID")
		sum := sha256.Sum256([]byte(seed))
		secret = sum[:]
	}

	app := &App{
		filesRoot:     filesRoot,
		sharesPath:    filepath.Join(dataDir, "shares.json"),
		spConfigPath:  spConfigPath,
		adminUser:     adminUser,
		adminPass:     adminPass,
		sessionSecret: secret,
		maxUploadMB:   maxMB,
		sp:            NewSharePointClient(spCfg),
		shares:        make(map[string]ShareLink),
		attempts:      make(map[string]loginAttempt),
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

	// SharePoint config & redirect
	mux.HandleFunc("GET /api/sharepoint/config", app.requireAdmin(app.handleGetSPConfig))
	mux.HandleFunc("POST /api/sharepoint/config", app.requireAdmin(app.handleSaveSPConfig))
	mux.HandleFunc("POST /api/sharepoint/resolve", app.requireAdmin(app.handleResolveSPURL))
	mux.HandleFunc("GET /api/sharepoint/redirect", app.requireAdmin(app.handleSPRedirect))

	// Admin folder & file routes (supports storage=local|sharepoint)
	mux.HandleFunc("GET /api/items", app.requireAdmin(app.handleListItems))
	mux.HandleFunc("POST /api/folders", app.requireAdmin(app.handleCreateFolder))
	mux.HandleFunc("DELETE /api/folders", app.requireAdmin(app.handleDeleteFolder))
	mux.HandleFunc("POST /api/upload", app.requireAdmin(app.handleAdminUpload))
	mux.HandleFunc("GET /api/download", app.requireAdmin(app.handleAdminDownload))
	mux.HandleFunc("DELETE /api/files", app.requireAdmin(app.handleAdminDeleteFile))
	mux.HandleFunc("PATCH /api/rename", app.requireAdmin(app.handleAdminRename))
	mux.HandleFunc("POST /api/move", app.requireAdmin(app.handleAdminMove))
	mux.HandleFunc("POST /api/copy", app.requireAdmin(app.handleAdminCopy))

	// Admin public-link management
	mux.HandleFunc("GET /api/shares", app.requireAdmin(app.handleListShares))
	mux.HandleFunc("POST /api/shares", app.requireAdmin(app.handleCreateShare))
	mux.HandleFunc("DELETE /api/shares", app.requireAdmin(app.handleDeleteShare))

	// Public share link UI & API
	mux.HandleFunc("GET /s/{token}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(sharePageBytes)
	})
	mux.HandleFunc("POST /api/public/{token}/login", app.handlePublicLogin)
	mux.HandleFunc("GET /api/public/{token}", app.handlePublicInfo)
	mux.HandleFunc("POST /api/public/{token}/upload", app.handlePublicUpload)
	mux.HandleFunc("GET /api/public/{token}/download", app.handlePublicDownload)
	mux.HandleFunc("DELETE /api/public/{token}/files", app.handlePublicDelete)
	mux.HandleFunc("PATCH /api/public/{token}/rename", app.handlePublicRename)

	mux.Handle("GET /", http.FileServer(http.FS(sub)))

	addr := ":" + port
	log.Printf("CloudDrop listening on %s (data=%s, sharepoint=%v)", addr, dataDir, app.sp.IsConfigured())
	if err := http.ListenAndServe(addr, securityHeaders(mux)); err != nil {
		log.Fatalf("server error: %v", err)
	}
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func isHTTPS(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func clientIPKey(r *http.Request, scope string) string {
	ip := r.RemoteAddr
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		if idx := strings.Index(xff, ","); idx > 0 {
			ip = strings.TrimSpace(xff[:idx])
		} else {
			ip = xff
		}
	}
	return scope + ":" + ip
}

func (a *App) checkRateLimit(key string) bool {
	a.rateMu.Lock()
	defer a.rateMu.Unlock()
	now := time.Now()
	att, ok := a.attempts[key]
	if ok && now.Before(att.resetAt) && att.fails >= 10 {
		return false
	}
	if ok && !now.Before(att.resetAt) {
		delete(a.attempts, key)
	}
	return true
}

func (a *App) recordLoginFail(key string) {
	a.rateMu.Lock()
	defer a.rateMu.Unlock()
	now := time.Now()
	att := a.attempts[key]
	if now.After(att.resetAt) {
		att = loginAttempt{fails: 0, resetAt: now.Add(5 * time.Minute)}
	}
	att.fails++
	a.attempts[key] = att
}

func (a *App) clearLoginFail(key string) {
	a.rateMu.Lock()
	delete(a.attempts, key)
	a.rateMu.Unlock()
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func parseStorage(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), "sharepoint") {
		return "sharepoint"
	}
	return "local"
}

func (a *App) loadShares() {
	if b, err := os.ReadFile(a.sharesPath); err == nil {
		var list []ShareLink
		if json.Unmarshal(b, &list) == nil {
			a.mu.Lock()
			for _, s := range list {
				if s.Storage == "" {
					s.Storage = "local"
				}
				a.shares[s.Token] = s
			}
			a.mu.Unlock()
		}
	}
	if a.sp != nil && a.sp.IsConfigured() {
		if b, err := a.sp.ReadMetaFile(".clouddrop_shares.json"); err == nil {
			var list []ShareLink
			if json.Unmarshal(b, &list) == nil {
				a.mu.Lock()
				for _, s := range list {
					if s.Storage == "" {
						s.Storage = "local"
					}
					a.shares[s.Token] = s
				}
				a.mu.Unlock()
			}
		}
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
	if err := os.WriteFile(a.sharesPath, b, 0o600); err != nil {
		return err
	}
	if a.sp != nil && a.sp.IsConfigured() {
		_ = a.sp.WriteMetaFile(".clouddrop_shares.json", b)
	}
	return nil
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

func (a *App) verifySignedToken(token string) (string, bool) {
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
	if err != nil || time.Now().Unix() > exp {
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

func (a *App) verifyToken(token string) (string, bool) {
	user, ok := a.verifySignedToken(token)
	if !ok || user != a.adminUser {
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

func (a *App) resolveLocalFolder(rel string) (string, string, error) {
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
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "ok",
		"sharepoint": a.sp.IsConfigured(),
	})
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	rlKey := clientIPKey(r, "admin")
	if !a.checkRateLimit(rlKey) {
		w.Header().Set("Retry-After", "300")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many login attempts, try again in 5 minutes"})
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	if !a.checkAdmin(body.Username, body.Password) {
		a.recordLoginFail(rlKey)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid username or password"})
		return
	}
	a.clearLoginFail(rlKey)
	exp := time.Now().Add(24 * time.Hour).Unix()
	http.SetCookie(w, &http.Cookie{
		Name:     "clouddrive_session",
		Value:    a.signToken(body.Username, exp),
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPS(r),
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
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged out"})
}

func (a *App) handleMe(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"username":              a.adminUser,
		"sharepoint_configured": a.sp.IsConfigured(),
	})
}

func (a *App) handleGetSPConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, a.sp.ConfigPublic())
}

func (a *App) handleSaveSPConfig(w http.ResponseWriter, r *http.Request) {
	var body SharePointConfig
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	a.sp.UpdateConfig(body)
	b, _ := json.MarshalIndent(a.sp.cfg, "", "  ")
	if err := os.WriteFile(a.spConfigPath, b, 0o600); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to save config"})
		return
	}
	writeJSON(w, http.StatusOK, a.sp.ConfigPublic())
}

func (a *App) handleResolveSPURL(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URL          string `json:"url"`
		TenantID     string `json:"tenant_id"`
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	res, err := a.sp.ResolveFromURL(body.URL, strings.TrimSpace(body.TenantID), strings.TrimSpace(body.ClientID), strings.TrimSpace(body.ClientSecret))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (a *App) handleSPRedirect(w http.ResponseWriter, r *http.Request) {
	if !a.sp.IsConfigured() {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "SharePoint is not configured"})
		return
	}
	clean, err := sanitizeRelPath(r.URL.Query().Get("path"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid path"})
		return
	}
	webURL, err := a.sp.GetWebURL(clean)
	if err != nil || webURL == "" {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "could not resolve SharePoint URL"})
		return
	}
	if r.URL.Query().Get("go") == "1" {
		http.Redirect(w, r, webURL, http.StatusFound)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"url": webURL})
}

func listLocalDirItems(dir string) ([]FolderItem, []FileItem, error) {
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
	storage := parseStorage(r.URL.Query().Get("storage"))
	clean, err := sanitizeRelPath(r.URL.Query().Get("path"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid path"})
		return
	}
	if storage == "sharepoint" {
		folders, files, webURL, err := a.sp.ListItems(clean)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"storage":  "sharepoint",
			"path":     clean,
			"web_url":  webURL,
			"folders":  folders,
			"files":    files,
		})
		return
	}

	absDir, clean, err := a.resolveLocalFolder(clean)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid path"})
		return
	}
	folders, files, err := listLocalDirItems(absDir)
	if err != nil {
		if os.IsNotExist(err) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "folder not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list folder"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"storage": "local",
		"path":    clean,
		"folders": folders,
		"files":   files,
	})
}

func (a *App) handleCreateFolder(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Storage string `json:"storage"`
		Path    string `json:"path"`
		Name    string `json:"name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	storage := parseStorage(body.Storage)
	folderName, err := sanitizeName(body.Name)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid folder name"})
		return
	}
	parentClean, err := sanitizeRelPath(body.Path)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid parent path"})
		return
	}
	createdPath := folderName
	if parentClean != "" {
		createdPath = parentClean + "/" + folderName
	}

	if storage == "sharepoint" {
		if err := a.sp.CreateFolder(parentClean, folderName); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]string{"storage": "sharepoint", "path": createdPath, "name": folderName})
		return
	}

	parentAbs, _, _ := a.resolveLocalFolder(parentClean)
	targetDir := filepath.Join(parentAbs, folderName)
	if _, err := os.Stat(targetDir); err == nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "A folder with this name already exists"})
		return
	}
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create folder"})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"storage": "local", "path": createdPath, "name": folderName})
}

func (a *App) handleDeleteFolder(w http.ResponseWriter, r *http.Request) {
	storage := parseStorage(r.URL.Query().Get("storage"))
	clean, err := sanitizeRelPath(r.URL.Query().Get("path"))
	if err != nil || clean == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid folder path"})
		return
	}

	if storage == "sharepoint" {
		if err := a.sp.DeleteItem(clean); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
	} else {
		absDir, _, _ := a.resolveLocalFolder(clean)
		if err := os.RemoveAll(absDir); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to delete folder"})
			return
		}
	}

	a.mu.Lock()
	for tok, s := range a.shares {
		if s.Storage == storage && (s.Folder == clean || strings.HasPrefix(s.Folder, clean+"/")) {
			delete(a.shares, tok)
		}
	}
	_ = a.saveSharesLocked()
	a.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"deleted": clean})
}

func nextUniqueFileName(name string, exists func(string) bool) string {
	if !exists(name) {
		return name
	}
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 1; i < 1000; i++ {
		cand := stem + " (" + strconv.Itoa(i) + ")" + ext
		if !exists(cand) {
			return cand
		}
	}
	return stem + "-" + strconv.FormatInt(time.Now().Unix(), 10) + ext
}

func (a *App) saveUploadedFiles(w http.ResponseWriter, r *http.Request, storage, relFolder string) ([]FileItem, bool) {
	conflictMode := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("conflict")))
	if conflictMode == "" {
		conflictMode = "ask"
	}
	r.Body = http.MaxBytesReader(w, r.Body, a.maxUploadMB<<20)
	reader, err := r.MultipartReader()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expected multipart/form-data"})
		return nil, false
	}

	var localDir string
	if storage == "local" {
		localDir, _, err = a.resolveLocalFolder(relFolder)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid path"})
			return nil, false
		}
		if err := os.MkdirAll(localDir, 0o755); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "storage unavailable"})
			return nil, false
		}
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

		itemExists := func(cand string) bool {
			if storage == "sharepoint" {
				tRel := cand
				if strings.Trim(relFolder, "/") != "" {
					tRel = strings.Trim(relFolder, "/") + "/" + cand
				}
				_, idErr := a.sp.GetItemID(tRel)
				return idErr == nil
			}
			_, stErr := os.Stat(filepath.Join(localDir, cand))
			return stErr == nil
		}

		if itemExists(safeName) {
			if conflictMode == "ask" {
				_ = part.Close()
				writeJSON(w, http.StatusConflict, map[string]any{
					"error":    "A file with this name already exists.",
					"conflict": true,
					"file":     safeName,
				})
				return nil, false
			}
			if conflictMode == "rename" {
				safeName = nextUniqueFileName(safeName, itemExists)
			}
		}

		var written int64
		if storage == "sharepoint" {
			written, err = a.sp.UploadFile(relFolder, safeName, part)
			_ = part.Close()
			if err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
				return nil, false
			}
		} else {
			tmpFile, err := os.CreateTemp(localDir, ".tmp-*")
			if err != nil {
				_ = part.Close()
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create temp file"})
				return nil, false
			}
			tmpPath := tmpFile.Name()
			var copyErr error
			written, copyErr = io.Copy(tmpFile, part)
			closeErr := tmpFile.Close()
			_ = part.Close()
			if copyErr != nil || closeErr != nil {
				_ = os.Remove(tmpPath)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to write file"})
				return nil, false
			}
			if err := os.Rename(tmpPath, filepath.Join(localDir, safeName)); err != nil {
				_ = os.Remove(tmpPath)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to save file"})
				return nil, false
			}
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

func serveLocalDownload(w http.ResponseWriter, r *http.Request, dir, rawFile string) {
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
	storage := parseStorage(r.URL.Query().Get("storage"))
	clean, err := sanitizeRelPath(r.URL.Query().Get("path"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid path"})
		return
	}
	if uploaded, ok := a.saveUploadedFiles(w, r, storage, clean); ok {
		writeJSON(w, http.StatusCreated, map[string]any{"uploaded": uploaded})
	}
}

func (a *App) handleAdminDownload(w http.ResponseWriter, r *http.Request) {
	storage := parseStorage(r.URL.Query().Get("storage"))
	clean, err := sanitizeRelPath(r.URL.Query().Get("path"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid path"})
		return
	}
	if storage == "sharepoint" {
		safeName, err := sanitizeName(r.URL.Query().Get("file"))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid filename"})
			return
		}
		a.sp.DownloadFile(w, clean, safeName)
		return
	}
	absDir, _, _ := a.resolveLocalFolder(clean)
	serveLocalDownload(w, r, absDir, r.URL.Query().Get("file"))
}

func (a *App) handleAdminDeleteFile(w http.ResponseWriter, r *http.Request) {
	storage := parseStorage(r.URL.Query().Get("storage"))
	clean, err := sanitizeRelPath(r.URL.Query().Get("path"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid path"})
		return
	}
	safeName, err := sanitizeName(r.URL.Query().Get("file"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid filename"})
		return
	}
	if storage == "sharepoint" {
		target := safeName
		if clean != "" {
			target = clean + "/" + safeName
		}
		if err := a.sp.DeleteItem(target); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"deleted": safeName})
		return
	}
	absDir, _, _ := a.resolveLocalFolder(clean)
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
	filterStorage := strings.TrimSpace(r.URL.Query().Get("storage"))
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make([]ShareLink, 0)
	for _, s := range a.shares {
		if (filterPath == "" || s.Folder == filterPath) && (filterStorage == "" || s.Storage == filterStorage) {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	writeJSON(w, http.StatusOK, map[string]any{"shares": out})
}

func hashSharePass(pass string) string {
	sum := sha256.Sum256([]byte(pass))
	return hex.EncodeToString(sum[:])
}

func effectiveShareCreds(s ShareLink) (string, string) {
	u := strings.TrimSpace(s.ClientUser)
	h := s.ClientPassHash
	if u == "" {
		u = "client"
	}
	if h == "" {
		h = hashSharePass("client")
	}
	return u, h
}

func (a *App) checkShareAuth(r *http.Request, s ShareLink) bool {
	u, _ := effectiveShareCreds(s)
	c, err := r.Cookie("clouddrop_share_" + s.Token)
	if err != nil {
		return false
	}
	sub, ok := a.verifySignedToken(c.Value)
	if !ok {
		return false
	}
	return sub == "share:"+s.Token+":"+u
}

func (a *App) handlePublicLogin(w http.ResponseWriter, r *http.Request) {
	s, ok := a.lookupShare(r.PathValue("token"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "public link not found"})
		return
	}
	rlKey := clientIPKey(r, "share:"+s.Token)
	if !a.checkRateLimit(rlKey) {
		w.Header().Set("Retry-After", "300")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many login attempts, try again in 5 minutes"})
		return
	}
	expectedUser, expectedHash := effectiveShareCreds(s)
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	uOK := subtle.ConstantTimeCompare([]byte(strings.TrimSpace(body.Username)), []byte(expectedUser)) == 1
	pOK := subtle.ConstantTimeCompare([]byte(hashSharePass(body.Password)), []byte(expectedHash)) == 1
	if !uOK || !pOK {
		a.recordLoginFail(rlKey)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid login ID or password"})
		return
	}
	a.clearLoginFail(rlKey)
	exp := time.Now().Add(24 * time.Hour).Unix()
	http.SetCookie(w, &http.Cookie{
		Name:     "clouddrop_share_" + s.Token,
		Value:    a.signToken("share:"+s.Token+":"+expectedUser, exp),
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   86400,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleCreateShare(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Storage    string `json:"storage"`
		Path       string `json:"path"`
		Permission string `json:"permission"` // "drop" | "edit" | "view"
		Label      string `json:"label"`
		ClientUser string `json:"client_user"`
		ClientPass string `json:"client_pass"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	cUser := strings.TrimSpace(body.ClientUser)
	cPass := body.ClientPass
	if cUser == "" {
		cUser = "client"
	}
	if cPass == "" {
		cPass = "client"
	}
	cHash := hashSharePass(cPass)
	clean, err := sanitizeRelPath(body.Path)
	if err != nil || clean == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "select a valid folder to share"})
		return
	}
	perm := strings.ToLower(strings.TrimSpace(body.Permission))
	if perm != "drop" && perm != "edit" && perm != "view" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "permission must be drop, edit, or view"})
		return
	}

	rawMode := strings.ToLower(strings.TrimSpace(body.Storage))
	targets := []string{parseStorage(rawMode)}
	if rawMode == "both" {
		if !a.sp.IsConfigured() {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "SharePoint is not configured"})
			return
		}
		targets = []string{"local", "sharepoint"}
	}

	created := make([]ShareLink, 0, len(targets))
	spWebURL := ""
	for _, st := range targets {
		if st == "sharepoint" {
			u, err := a.sp.GetWebURL(clean)
			if err != nil {
				if rawMode == "both" {
					// Ensure folder exists on SharePoint when sharing to both
					parent := ""
					name := clean
					if idx := strings.LastIndex(clean, "/"); idx >= 0 {
						parent = clean[:idx]
						name = clean[idx+1:]
					}
					if cErr := a.sp.CreateFolder(parent, name); cErr != nil {
						writeJSON(w, http.StatusBadGateway, map[string]string{"error": cErr.Error()})
						return
					}
					u, _ = a.sp.GetWebURL(clean)
				} else {
					writeJSON(w, http.StatusNotFound, map[string]string{"error": "SharePoint folder not found"})
					return
				}
			}
			spWebURL = u
		} else {
			absDir, _, _ := a.resolveLocalFolder(clean)
			if stat, err := os.Stat(absDir); err != nil || !stat.IsDir() {
				if rawMode == "both" {
					if mkErr := os.MkdirAll(absDir, 0o755); mkErr != nil {
						writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create local folder"})
						return
					}
				} else {
					writeJSON(w, http.StatusNotFound, map[string]string{"error": "folder does not exist"})
					return
				}
			}
		}

		raw := make([]byte, 12)
		if _, err := rand.Read(raw); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "token generation failed"})
			return
		}
		token := hex.EncodeToString(raw)
		var spDriveID, spRootID string
		if st == "sharepoint" {
			spDriveID, spRootID = a.sp.ActiveScope()
		}
		link := ShareLink{
			Token:          token,
			Storage:        st,
			Folder:         clean,
			Permission:     perm,
			Label:          strings.TrimSpace(body.Label),
			ClientUser:     cUser,
			ClientPassHash: cHash,
			SPDriveID:      spDriveID,
			SPRootFolderID: spRootID,
			CreatedAt:      time.Now().UTC().Format(time.RFC3339),
		}
		created = append(created, link)
	}

	a.mu.Lock()
	for _, l := range created {
		a.shares[l.Token] = l
	}
	err = a.saveSharesLocked()
	a.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to save share"})
		return
	}

	if rawMode == "both" {
		writeJSON(w, http.StatusCreated, map[string]any{
			"shares":         created,
			"sharepoint_url": spWebURL,
		})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":          created[0].Token,
		"storage":        created[0].Storage,
		"folder":         created[0].Folder,
		"permission":     created[0].Permission,
		"label":          created[0].Label,
		"created_at":     created[0].CreatedAt,
		"sharepoint_url": spWebURL,
	})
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

func (a *App) lookupShare(token string) (ShareLink, bool) {
	a.mu.RLock()
	s, ok := a.shares[token]
	a.mu.RUnlock()
	if !ok && a.sp != nil && a.sp.IsConfigured() {
		a.loadShares()
		a.mu.RLock()
		s, ok = a.shares[token]
		a.mu.RUnlock()
	}
	if !ok {
		return ShareLink{}, false
	}
	if s.Storage == "" {
		s.Storage = "local"
	}
	if s.Storage == "sharepoint" {
		if a.sp == nil || !a.sp.IsConfigured() {
			return ShareLink{}, false
		}
		curDrive, curRoot := a.sp.ActiveScope()
		if s.SPDriveID != "" && (s.SPDriveID != curDrive || s.SPRootFolderID != curRoot) {
			return ShareLink{}, false
		}
	}
	if s.Storage == "local" {
		absDir, _, err := a.resolveLocalFolder(s.Folder)
		if err != nil {
			return ShareLink{}, false
		}
		if stat, err := os.Stat(absDir); err != nil || !stat.IsDir() {
			return ShareLink{}, false
		}
	}
	return s, true
}

func (a *App) handlePublicInfo(w http.ResponseWriter, r *http.Request) {
	s, ok := a.lookupShare(r.PathValue("token"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "public link not found or expired"})
		return
	}
	if !a.checkShareAuth(r, s) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error":         "authentication required",
			"auth_required": true,
			"folder":        filepath.Base(s.Folder),
			"label":         s.Label,
		})
		return
	}
	resp := map[string]any{
		"folder":     filepath.Base(s.Folder),
		"storage":    s.Storage,
		"permission": s.Permission,
		"label":      s.Label,
	}
	if s.Permission == "edit" || s.Permission == "view" {
		if s.Storage == "sharepoint" {
			_, files, _, err := a.sp.ListItems(s.Folder)
			if err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to read SharePoint folder"})
				return
			}
			resp["files"] = files
		} else {
			absDir, _, _ := a.resolveLocalFolder(s.Folder)
			_, files, err := listLocalDirItems(absDir)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to read folder"})
				return
			}
			resp["files"] = files
		}
	} else {
		resp["files"] = []FileItem{}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) handlePublicUpload(w http.ResponseWriter, r *http.Request) {
	s, ok := a.lookupShare(r.PathValue("token"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "public link not found"})
		return
	}
	if !a.checkShareAuth(r, s) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	if s.Permission != "drop" && s.Permission != "edit" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "uploads are disabled for this link"})
		return
	}
	if uploaded, ok := a.saveUploadedFiles(w, r, s.Storage, s.Folder); ok {
		writeJSON(w, http.StatusCreated, map[string]any{"uploaded": uploaded})
	}
}

func (a *App) handlePublicDownload(w http.ResponseWriter, r *http.Request) {
	s, ok := a.lookupShare(r.PathValue("token"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "public link not found"})
		return
	}
	if !a.checkShareAuth(r, s) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	if s.Permission != "edit" && s.Permission != "view" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "downloads are disabled on this File Drop link"})
		return
	}
	if s.Storage == "sharepoint" {
		safeName, err := sanitizeName(r.URL.Query().Get("file"))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid filename"})
			return
		}
		a.sp.DownloadFile(w, s.Folder, safeName)
		return
	}
	absDir, _, _ := a.resolveLocalFolder(s.Folder)
	serveLocalDownload(w, r, absDir, r.URL.Query().Get("file"))
}

func (a *App) handlePublicDelete(w http.ResponseWriter, r *http.Request) {
	s, ok := a.lookupShare(r.PathValue("token"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "public link not found"})
		return
	}
	if !a.checkShareAuth(r, s) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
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
	if s.Storage == "sharepoint" {
		if err := a.sp.DeleteItem(s.Folder + "/" + safeName); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"deleted": safeName})
		return
	}
	absDir, _, _ := a.resolveLocalFolder(s.Folder)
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

func (a *App) handleAdminRename(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Storage string `json:"storage"`
		Path    string `json:"path"`
		OldName string `json:"old_name"`
		NewName string `json:"new_name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	storage := parseStorage(body.Storage)
	parentClean, err := sanitizeRelPath(body.Path)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid path"})
		return
	}
	oldSafe, err := sanitizeName(body.OldName)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid old name"})
		return
	}
	newSafe, err := sanitizeName(body.NewName)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid new name"})
		return
	}
	if oldSafe == newSafe {
		writeJSON(w, http.StatusOK, map[string]string{"name": newSafe})
		return
	}

	oldRel := oldSafe
	newRel := newSafe
	if parentClean != "" {
		oldRel = parentClean + "/" + oldSafe
		newRel = parentClean + "/" + newSafe
	}

	if storage == "sharepoint" {
		if err := a.sp.RenameItem(oldRel, newSafe); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
	} else {
		parentAbs, _, _ := a.resolveLocalFolder(parentClean)
		oldPath := filepath.Join(parentAbs, oldSafe)
		newPath := filepath.Join(parentAbs, newSafe)
		if _, err := os.Stat(newPath); err == nil {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "an item with that name already exists"})
			return
		}
		if err := os.Rename(oldPath, newPath); err != nil {
			if os.IsNotExist(err) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "item not found"})
				return
			}
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to rename item"})
			return
		}
	}

	// Update any matching share folder paths
	a.mu.Lock()
	changed := false
	for tok, s := range a.shares {
		if s.Storage == storage {
			if s.Folder == oldRel {
				s.Folder = newRel
				a.shares[tok] = s
				changed = true
			} else if strings.HasPrefix(s.Folder, oldRel+"/") {
				s.Folder = newRel + strings.TrimPrefix(s.Folder, oldRel)
				a.shares[tok] = s
				changed = true
			}
		}
	}
	if changed {
		_ = a.saveSharesLocked()
	}
	a.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]string{"old_name": oldSafe, "new_name": newSafe})
}

func (a *App) handlePublicRename(w http.ResponseWriter, r *http.Request) {
	s, ok := a.lookupShare(r.PathValue("token"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "public link not found"})
		return
	}
	if !a.checkShareAuth(r, s) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	if s.Permission != "edit" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "rename requires Upload & Edit permission"})
		return
	}
	var body struct {
		OldName string `json:"old_name"`
		NewName string `json:"new_name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	oldSafe, err := sanitizeName(body.OldName)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid old name"})
		return
	}
	newSafe, err := sanitizeName(body.NewName)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid new name"})
		return
	}
	if oldSafe == newSafe {
		writeJSON(w, http.StatusOK, map[string]string{"name": newSafe})
		return
	}
	if s.Storage == "sharepoint" {
		if err := a.sp.RenameItem(s.Folder+"/"+oldSafe, newSafe); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"old_name": oldSafe, "new_name": newSafe})
		return
	}
	absDir, _, _ := a.resolveLocalFolder(s.Folder)
	oldPath := filepath.Join(absDir, oldSafe)
	newPath := filepath.Join(absDir, newSafe)
	if _, err := os.Stat(newPath); err == nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "a file with that name already exists"})
		return
	}
	if err := os.Rename(oldPath, newPath); err != nil {
		if os.IsNotExist(err) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "file not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to rename file"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"old_name": oldSafe, "new_name": newSafe})
}

func copyLocalPath(src, dst string) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if info.IsDir() {
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := copyLocalPath(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
				return err
			}
		}
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

func (a *App) handleAdminMove(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Storage string `json:"storage"`
		SrcPath string `json:"src_path"`
		DestDir string `json:"dest_dir"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	storage := parseStorage(body.Storage)
	srcClean, err := sanitizeRelPath(body.SrcPath)
	if err != nil || srcClean == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid source path"})
		return
	}
	destClean, err := sanitizeRelPath(body.DestDir)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid destination folder"})
		return
	}
	if destClean == srcClean || strings.HasPrefix(destClean, srcClean+"/") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cannot move a folder into itself"})
		return
	}

	baseName := filepath.Base(filepath.FromSlash(srcClean))
	newRel := baseName
	if destClean != "" {
		newRel = destClean + "/" + baseName
	}
	if newRel == srcClean {
		writeJSON(w, http.StatusOK, map[string]string{"path": newRel})
		return
	}

	if storage == "sharepoint" {
		if err := a.sp.MoveItem(srcClean, destClean, ""); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
	} else {
		srcAbs, _, _ := a.resolveLocalFolder(srcClean)
		destDirAbs, _, _ := a.resolveLocalFolder(destClean)
		if err := os.MkdirAll(destDirAbs, 0o755); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to prepare destination"})
			return
		}
		dstAbs := filepath.Join(destDirAbs, baseName)
		if _, err := os.Stat(dstAbs); err == nil {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "item already exists at destination"})
			return
		}
		if err := os.Rename(srcAbs, dstAbs); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to move item"})
			return
		}
	}

	a.mu.Lock()
	changed := false
	for tok, s := range a.shares {
		if s.Storage == storage {
			if s.Folder == srcClean {
				s.Folder = newRel
				a.shares[tok] = s
				changed = true
			} else if strings.HasPrefix(s.Folder, srcClean+"/") {
				s.Folder = newRel + strings.TrimPrefix(s.Folder, srcClean)
				a.shares[tok] = s
				changed = true
			}
		}
	}
	if changed {
		_ = a.saveSharesLocked()
	}
	a.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"path": newRel})
}

func (a *App) handleAdminCopy(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Storage string `json:"storage"`
		SrcPath string `json:"src_path"`
		DestDir string `json:"dest_dir"`
		NewName string `json:"new_name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	storage := parseStorage(body.Storage)
	srcClean, err := sanitizeRelPath(body.SrcPath)
	if err != nil || srcClean == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid source path"})
		return
	}
	destClean, err := sanitizeRelPath(body.DestDir)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid destination folder"})
		return
	}
	targetName := filepath.Base(filepath.FromSlash(srcClean))
	if strings.TrimSpace(body.NewName) != "" {
		targetName, err = sanitizeName(body.NewName)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid new name"})
			return
		}
	}

	if storage == "sharepoint" {
		if err := a.sp.CopyItem(srcClean, destClean, targetName); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"name": targetName})
		return
	}

	srcAbs, _, _ := a.resolveLocalFolder(srcClean)
	destDirAbs, _, _ := a.resolveLocalFolder(destClean)
	if err := os.MkdirAll(destDirAbs, 0o755); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to prepare destination"})
		return
	}
	dstAbs := filepath.Join(destDirAbs, targetName)
	if _, err := os.Stat(dstAbs); err == nil {
		ext := filepath.Ext(targetName)
		stem := strings.TrimSuffix(targetName, ext)
		targetName = stem + " - Copy" + ext
		dstAbs = filepath.Join(destDirAbs, targetName)
	}
	if err := copyLocalPath(srcAbs, dstAbs); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to copy item"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"name": targetName})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
