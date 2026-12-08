package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
	"sync"
	"time"
)

type SharePointConfig struct {
	TenantID     string `json:"tenant_id"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	DriveID      string `json:"drive_id"`
	RootFolderID string `json:"root_folder_id"`
	SiteURL      string `json:"site_url,omitempty"`
}

type SharePointClient struct {
	mu          sync.Mutex
	cfg         SharePointConfig
	accessToken string
	tokenExpiry time.Time
	httpClient  *http.Client
}

func NewSharePointClient(cfg SharePointConfig) *SharePointClient {
	return &SharePointClient{
		cfg:        cfg,
		httpClient: &http.Client{Timeout: 60 * time.Second},
	}
}

func (sp *SharePointClient) IsConfigured() bool {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	return sp.cfg.TenantID != "" && sp.cfg.ClientID != "" && sp.cfg.ClientSecret != "" && sp.cfg.DriveID != ""
}

func (sp *SharePointClient) ConfigPublic() map[string]any {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	return map[string]any{
		"configured":     sp.cfg.TenantID != "" && sp.cfg.ClientID != "" && sp.cfg.ClientSecret != "" && sp.cfg.DriveID != "",
		"tenant_id":      sp.cfg.TenantID,
		"client_id":      sp.cfg.ClientID,
		"drive_id":       sp.cfg.DriveID,
		"root_folder_id": sp.cfg.RootFolderID,
		"site_url":       sp.cfg.SiteURL,
		"has_secret":     sp.cfg.ClientSecret != "",
	}
}

func (sp *SharePointClient) UpdateConfig(cfg SharePointConfig) {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if cfg.ClientSecret == "" {
		cfg.ClientSecret = sp.cfg.ClientSecret
	}
	sp.cfg = cfg
	sp.accessToken = ""
	sp.tokenExpiry = time.Time{}
}

func (sp *SharePointClient) getToken() (string, error) {
	sp.mu.Lock()
	defer sp.mu.Unlock()

	if sp.cfg.TenantID == "" || sp.cfg.ClientID == "" || sp.cfg.ClientSecret == "" || sp.cfg.DriveID == "" {
		return "", errors.New("SharePoint is not configured")
	}
	if sp.accessToken != "" && time.Now().Before(sp.tokenExpiry.Add(-60*time.Second)) {
		return sp.accessToken, nil
	}

	form := url.Values{}
	form.Set("client_id", sp.cfg.ClientID)
	form.Set("client_secret", sp.cfg.ClientSecret)
	form.Set("scope", "https://graph.microsoft.com/.default")
	form.Set("grant_type", "client_credentials")

	tokenURL := fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", url.PathEscape(sp.cfg.TenantID))
	resp, err := sp.httpClient.PostForm(tokenURL, form)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	var tokResp struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		ErrorDesc   string `json:"error_description"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokResp); err != nil {
		return "", err
	}
	if resp.StatusCode >= 300 || tokResp.AccessToken == "" {
		return "", fmt.Errorf("SharePoint auth failed: %s", tokResp.ErrorDesc)
	}
	sp.accessToken = tokResp.AccessToken
	if tokResp.ExpiresIn <= 0 {
		tokResp.ExpiresIn = 3500
	}
	sp.tokenExpiry = time.Now().Add(time.Duration(tokResp.ExpiresIn) * time.Second)
	return sp.accessToken, nil
}

func (sp *SharePointClient) baseItemURL(relPath string) string {
	sp.mu.Lock()
	driveID := sp.cfg.DriveID
	rootID := sp.cfg.RootFolderID
	sp.mu.Unlock()

	clean := strings.Trim(relPath, "/")
	if rootID == "" {
		if clean == "" {
			return fmt.Sprintf("https://graph.microsoft.com/v1.0/drives/%s/root", url.PathEscape(driveID))
		}
		return fmt.Sprintf("https://graph.microsoft.com/v1.0/drives/%s/root:/%s:", url.PathEscape(driveID), escapeGraphPath(clean))
	}
	if clean == "" {
		return fmt.Sprintf("https://graph.microsoft.com/v1.0/drives/%s/items/%s", url.PathEscape(driveID), url.PathEscape(rootID))
	}
	return fmt.Sprintf("https://graph.microsoft.com/v1.0/drives/%s/items/%s:/%s:", url.PathEscape(driveID), url.PathEscape(rootID), escapeGraphPath(clean))
}

func escapeGraphPath(rel string) string {
	parts := strings.Split(rel, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return path.Join(parts...)
}

func (sp *SharePointClient) doGraph(method, rawURL string, body io.Reader, contentType string) (*http.Response, error) {
	tok, err := sp.getToken()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(method, rawURL, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return sp.httpClient.Do(req)
}

func (sp *SharePointClient) GetWebURL(relPath string) (string, error) {
	u := sp.baseItemURL(relPath) + "?$select=id,name,webUrl"
	resp, err := sp.doGraph(http.MethodGet, u, nil, "")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("SharePoint error (%d): %s", resp.StatusCode, string(b))
	}
	var item struct {
		WebURL string `json:"webUrl"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&item); err != nil {
		return "", err
	}
	return item.WebURL, nil
}

func (sp *SharePointClient) ListItems(relPath string) ([]FolderItem, []FileItem, string, error) {
	webURL, _ := sp.GetWebURL(relPath)

	u := sp.baseItemURL(relPath) + "/children?$top=200&$select=id,name,size,lastModifiedDateTime,folder,webUrl"
	resp, err := sp.doGraph(http.MethodGet, u, nil, "")
	if err != nil {
		return nil, nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, nil, "", fmt.Errorf("SharePoint list failed (%d): %s", resp.StatusCode, string(b))
	}

	var data struct {
		Value []struct {
			Name                 string `json:"name"`
			Size                 int64  `json:"size"`
			LastModifiedDateTime string `json:"lastModifiedDateTime"`
			Folder               *struct {
				ChildCount int `json:"childCount"`
			} `json:"folder"`
		} `json:"value"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return nil, nil, "", err
	}

	folders := make([]FolderItem, 0)
	files := make([]FileItem, 0)
	for _, it := range data.Value {
		if it.Name == ".clouddrop_shares.json" {
			continue
		}
		if it.Folder != nil {
			folders = append(folders, FolderItem{Name: it.Name, ModifiedAt: it.LastModifiedDateTime})
		} else {
			files = append(files, FileItem{Name: it.Name, Size: it.Size, ModifiedAt: it.LastModifiedDateTime})
		}
	}
	sort.Slice(folders, func(i, j int) bool { return strings.ToLower(folders[i].Name) < strings.ToLower(folders[j].Name) })
	sort.Slice(files, func(i, j int) bool { return files[i].ModifiedAt > files[j].ModifiedAt })
	return folders, files, webURL, nil
}

func (sp *SharePointClient) CreateFolder(parentRel, name string) error {
	u := sp.baseItemURL(parentRel) + "/children"
	payload, _ := json.Marshal(map[string]any{
		"name":                              name,
		"folder":                            map[string]any{},
		"@microsoft.graph.conflictBehavior": "fail",
	})
	resp, err := sp.doGraph(http.MethodPost, u, bytes.NewReader(payload), "application/json")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("SharePoint create folder failed (%d): %s", resp.StatusCode, string(b))
	}
	return nil
}

func (sp *SharePointClient) DeleteItem(relPath string) error {
	u := sp.baseItemURL(relPath)
	resp, err := sp.doGraph(http.MethodDelete, u, nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("SharePoint delete failed (%d): %s", resp.StatusCode, string(b))
	}
	return nil
}

func (sp *SharePointClient) RenameItem(relPath, newName string) error {
	u := sp.baseItemURL(relPath)
	payload, _ := json.Marshal(map[string]string{"name": newName})
	resp, err := sp.doGraph(http.MethodPatch, u, bytes.NewReader(payload), "application/json")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("SharePoint rename failed (%d): %s", resp.StatusCode, string(b))
	}
	return nil
}

func (sp *SharePointClient) GetItemID(relPath string) (string, error) {
	u := sp.baseItemURL(relPath) + "?$select=id"
	resp, err := sp.doGraph(http.MethodGet, u, nil, "")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("SharePoint lookup failed (%d): %s", resp.StatusCode, string(b))
	}
	var it struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&it); err != nil {
		return "", err
	}
	return it.ID, nil
}

func (sp *SharePointClient) MoveItem(srcRel, destParentRel, newName string) error {
	destID, err := sp.GetItemID(destParentRel)
	if err != nil {
		return err
	}
	bodyMap := map[string]any{
		"parentReference": map[string]string{"id": destID},
	}
	if newName != "" {
		bodyMap["name"] = newName
	}
	payload, _ := json.Marshal(bodyMap)
	resp, err := sp.doGraph(http.MethodPatch, sp.baseItemURL(srcRel), bytes.NewReader(payload), "application/json")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("SharePoint move failed (%d): %s", resp.StatusCode, string(b))
	}
	return nil
}

func (sp *SharePointClient) CopyItem(srcRel, destParentRel, newName string) error {
	destID, err := sp.GetItemID(destParentRel)
	if err != nil {
		return err
	}
	sp.mu.Lock()
	driveID := sp.cfg.DriveID
	sp.mu.Unlock()

	bodyMap := map[string]any{
		"parentReference": map[string]string{
			"driveId": driveID,
			"id":      destID,
		},
	}
	if newName != "" {
		bodyMap["name"] = newName
	}
	payload, _ := json.Marshal(bodyMap)
	resp, err := sp.doGraph(http.MethodPost, sp.baseItemURL(srcRel)+"/copy", bytes.NewReader(payload), "application/json")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("SharePoint copy failed (%d): %s", resp.StatusCode, string(b))
	}
	return nil
}

func (sp *SharePointClient) UploadFile(relFolder, fileName string, r io.Reader) (int64, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return 0, err
	}
	targetRel := fileName
	if strings.Trim(relFolder, "/") != "" {
		targetRel = strings.Trim(relFolder, "/") + "/" + fileName
	}

	// Simple upload for <= 4 MB; upload session for larger files
	if len(data) <= 4*1024*1024 {
		u := sp.baseItemURL(targetRel) + "/content"
		resp, err := sp.doGraph(http.MethodPut, u, bytes.NewReader(data), "application/octet-stream")
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return 0, fmt.Errorf("SharePoint upload failed (%d): %s", resp.StatusCode, string(b))
		}
		return int64(len(data)), nil
	}

	sessionURL := sp.baseItemURL(targetRel) + "/createUploadSession"
	sessBody, _ := json.Marshal(map[string]any{
		"item": map[string]any{"@microsoft.graph.conflictBehavior": "replace"},
	})
	resp, err := sp.doGraph(http.MethodPost, sessionURL, bytes.NewReader(sessBody), "application/json")
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return 0, fmt.Errorf("SharePoint upload session failed (%d): %s", resp.StatusCode, string(b))
	}
	var sess struct {
		UploadURL string `json:"uploadUrl"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&sess); err != nil || sess.UploadURL == "" {
		return 0, errors.New("missing SharePoint uploadUrl")
	}

	const chunkSize = 5 * 1024 * 1024
	total := len(data)
	for start := 0; start < total; start += chunkSize {
		end := start + chunkSize
		if end > total {
			end = total
		}
		req, err := http.NewRequest(http.MethodPut, sess.UploadURL, bytes.NewReader(data[start:end]))
		if err != nil {
			return 0, err
		}
		req.Header.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end-1, total))
		cResp, err := sp.httpClient.Do(req)
		if err != nil {
			return 0, err
		}
		_ = cResp.Body.Close()
		if cResp.StatusCode >= 300 {
			return 0, fmt.Errorf("SharePoint chunk upload failed (%d)", cResp.StatusCode)
		}
	}
	return int64(total), nil
}

func (sp *SharePointClient) DownloadFile(w http.ResponseWriter, relFolder, fileName string) {
	targetRel := fileName
	if strings.Trim(relFolder, "/") != "" {
		targetRel = strings.Trim(relFolder, "/") + "/" + fileName
	}
	u := sp.baseItemURL(targetRel) + "/content"
	resp, err := sp.doGraph(http.MethodGet, u, nil, "")
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		writeJSON(w, resp.StatusCode, map[string]string{"error": "SharePoint download failed"})
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+fileName+`"`)
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	_, _ = io.Copy(w, resp.Body)
}

func (sp *SharePointClient) ReadMetaFile(name string) ([]byte, error) {
	u := sp.baseItemURL(name) + "/content"
	resp, err := sp.doGraph(http.MethodGet, u, nil, "")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("meta read failed (%d)", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 2<<20))
}

func (sp *SharePointClient) WriteMetaFile(name string, data []byte) error {
	u := sp.baseItemURL(name) + "/content"
	resp, err := sp.doGraph(http.MethodPut, u, bytes.NewReader(data), "application/json")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("meta write failed (%d)", resp.StatusCode)
	}
	return nil
}
