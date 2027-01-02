//go:build windows || linux || darwin

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	rdpMaxUploadBytes      int64 = 5 << 30    // 5 GB per request (int64 for 32-bit x86/arm safety)
	rdpSplitThresholdBytes int64 = 3500 << 20 // ~3.42 GB per part (safely under FAT32 4 GB limit)
)

type rdpUploadedFile struct {
	Name  string   `json:"name"`
	Path  string   `json:"path"`
	Size  int64    `json:"size"`
	Split bool     `json:"split,omitempty"`
	Parts []string `json:"parts,omitempty"`
}

func rdpUploadDir() (string, error) {
	tryDir := func(dir string) bool {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return false
		}
		f, terr := os.CreateTemp(dir, ".df5c-write-test-*")
		if terr != nil {
			return false
		}
		name := f.Name()
		_ = f.Close()
		_ = os.Remove(name)
		return true
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		dir := filepath.Join(home, "Downloads")
		if tryDir(dir) {
			return dir, nil
		}
	}
	// systemd services often run as root without HOME set
	if os.Geteuid() == 0 {
		if tryDir("/root/Downloads") {
			return "/root/Downloads", nil
		}
	}
	fallback := filepath.Join(os.TempDir(), "df5c-downloads")
	if err := os.MkdirAll(fallback, 0o755); err != nil {
		return "", err
	}
	return fallback, nil
}

func rdpSanitizeFilename(raw string) string {
	name := filepath.Base(strings.ReplaceAll(raw, "\\", "/"))
	replacer := strings.NewReplacer(
		"<", "_", ">", "_", ":", "_", "\"", "_",
		"/", "_", "\\", "_", "|", "_", "?", "_", "*", "_",
	)
	name = replacer.Replace(name)
	var b strings.Builder
	for _, r := range name {
		if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
	}
	name = strings.TrimSpace(strings.Trim(b.String(), "."))
	if name == "" || name == "." || name == ".." {
		return "upload_" + time.Now().Format("20060102_150405")
	}
	return name
}

func rdpUniquePath(dir, filename string) string {
	candidate := filepath.Join(dir, filename)
	if _, err := os.Stat(candidate); os.IsNotExist(err) {
		return candidate
	}
	ext := filepath.Ext(filename)
	base := strings.TrimSuffix(filename, ext)
	for i := 1; i <= 9999; i++ {
		next := filepath.Join(dir, fmt.Sprintf("%s (%d)%s", base, i, ext))
		if _, err := os.Stat(next); os.IsNotExist(err) {
			return next
		}
	}
	return filepath.Join(dir, fmt.Sprintf("%s_%d%s", base, time.Now().UnixNano(), ext))
}

func rdpWriteMergeGuide(dir, targetName string, partNames []string) {
	winParts := make([]string, 0, len(partNames))
	unixParts := make([]string, 0, len(partNames))
	for _, p := range partNames {
		winParts = append(winParts, `"`+p+`"`)
		unixParts = append(unixParts, `"`+p+`"`)
	}
	content := fmt.Sprintf(
		"DF-5C P2P 大文件自动切片合并说明\r\n"+
			"原始文件名: %s\r\n"+
			"分卷数量: %d\r\n\r\n"+
			"Windows CMD 合并命令（在 Downloads 目录执行）:\r\n"+
			"copy /b %s \"%s\"\r\n\r\n"+
			"Linux / macOS 合并命令:\r\n"+
			"cat %s > \"%s\"\r\n",
		targetName,
		len(partNames),
		strings.Join(winParts, "+"), targetName,
		strings.Join(unixParts, " "), targetName,
	)
	guidePath := rdpUniquePath(dir, targetName+".merge.txt")
	_ = os.WriteFile(guidePath, []byte(content), 0o644)
}

func rdpSaveWithAutoSplit(saveDir, safeName string, src io.Reader) (rdpUploadedFile, error) {
	firstPath := rdpUniquePath(saveDir, safeName)
	targetName := filepath.Base(firstPath)

	curFile, err := os.OpenFile(firstPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
	if err != nil {
		return rdpUploadedFile{}, err
	}

	buf := make([]byte, 1<<20) // 1 MB streaming buffer
	var totalBytes, curBytes int64
	var partPaths []string
	var partNames []string
	splitMode := false
	partIdx := 1

	cleanupAll := func() {
		if curFile != nil {
			_ = curFile.Close()
			curFile = nil
		}
		if !splitMode {
			_ = os.Remove(firstPath)
			return
		}
		for _, p := range partPaths {
			_ = os.Remove(p)
		}
	}

	rotatePart := func() error {
		if err := curFile.Close(); err != nil {
			curFile = nil
			return err
		}
		curFile = nil

		if !splitMode {
			p1Path := rdpUniquePath(saveDir, fmt.Sprintf("%s.part%03d", targetName, 1))
			if err := os.Rename(firstPath, p1Path); err != nil {
				return err
			}
			partPaths = append(partPaths, p1Path)
			partNames = append(partNames, filepath.Base(p1Path))
			splitMode = true
			partIdx = 2
		} else {
			partIdx++
		}

		nextPath := rdpUniquePath(saveDir, fmt.Sprintf("%s.part%03d", targetName, partIdx))
		f, err := os.OpenFile(nextPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
		if err != nil {
			return err
		}
		curFile = f
		curBytes = 0
		partPaths = append(partPaths, nextPath)
		partNames = append(partNames, filepath.Base(nextPath))
		return nil
	}

	for {
		n, readErr := src.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			for len(chunk) > 0 {
				remain := rdpSplitThresholdBytes - curBytes
				if remain <= 0 {
					if err := rotatePart(); err != nil {
						cleanupAll()
						return rdpUploadedFile{}, err
					}
					remain = rdpSplitThresholdBytes
				}
				toWrite := int64(len(chunk))
				if toWrite > remain {
					toWrite = remain
				}
				wn, werr := curFile.Write(chunk[:toWrite])
				if werr != nil {
					cleanupAll()
					return rdpUploadedFile{}, werr
				}
				curBytes += int64(wn)
				totalBytes += int64(wn)
				chunk = chunk[wn:]
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			cleanupAll()
			return rdpUploadedFile{}, readErr
		}
	}

	if err := curFile.Close(); err != nil {
		cleanupAll()
		return rdpUploadedFile{}, err
	}
	curFile = nil

	if splitMode {
		rdpWriteMergeGuide(saveDir, targetName, partNames)
		log.Printf("[RDP] large file uploaded & auto-split: %s (%d bytes, %d parts)", targetName, totalBytes, len(partNames))
		return rdpUploadedFile{
			Name:  targetName,
			Path:  saveDir,
			Size:  totalBytes,
			Split: true,
			Parts: partNames,
		}, nil
	}

	log.Printf("[RDP] file uploaded: %s (%d bytes)", firstPath, totalBytes)
	return rdpUploadedFile{
		Name: targetName,
		Path: firstPath,
		Size: totalBytes,
	}, nil
}

func handleRDPUpload(w http.ResponseWriter, r *http.Request, checkToken func(string) bool) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	if token == "" {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			token = strings.TrimSpace(auth[7:])
		}
	}
	if checkToken == nil || !checkToken(token) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "登录状态已失效，请刷新页面重新登录"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, rdpMaxUploadBytes+(10<<20))
	mr, err := r.MultipartReader()
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "无效的上传请求: " + err.Error()})
		return
	}

	saveDir, err := rdpUploadDir()
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "无法创建下载目录: " + err.Error()})
		return
	}

	var saved []rdpUploadedFile
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "读取上传内容失败: " + err.Error()})
			return
		}
		rawName := part.FileName()
		if part.FormName() != "file" || rawName == "" {
			_ = part.Close()
			continue
		}

		safeName := rdpSanitizeFilename(rawName)
		item, saveErr := rdpSaveWithAutoSplit(saveDir, safeName, part)
		_ = part.Close()
		if saveErr != nil {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "保存文件失败: " + saveErr.Error()})
			return
		}
		saved = append(saved, item)
	}

	if len(saved) == 0 {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "未收到有效文件"})
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":    true,
		"dir":   saveDir,
		"count": len(saved),
		"saved": saved,
	})
}
