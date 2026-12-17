package main

// FIXED version — mitigations for:
//   - Stored XSS via arbitrary file upload (CWE-434 / CWE-79)
//   - Uncontrolled filename via os.CreateTemp "*" wildcard (CWE-73)
//
// Changes vs. vulnerable main.go:
//   1) The stored name is a random token, never the user-supplied filename,
//      so the Go "os.CreateTemp *" wildcard cannot be abused.
//   2) The extension is taken from a strict allow-list; unknown types are rejected.
//   3) Uploads are always served as application/octet-stream with
//      X-Content-Type-Options: nosniff so the browser can never execute them.
//   4) File content is validated against an image signature (magic bytes).

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const uploadDir = "/app/src/uploads"

var allowedExt = map[string]string{
	".jpg":  "image/jpeg",
	".jpeg": "image/jpeg",
	".png":  "image/png",
	".gif":  "image/gif",
}

func main() {
	if _, err := os.Stat(uploadDir); os.IsNotExist(err) {
		os.Mkdir(uploadDir, 0755)
	}
	http.HandleFunc("/", serveHTML)
	http.HandleFunc("/upload", handleUpload)
	http.Handle("/uploads/", http.StripPrefix("/uploads/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		filePath := filepath.Join(uploadDir, filepath.Base(r.URL.Path))
		realPath, err := filepath.Abs(filePath)
		if err != nil || !strings.HasPrefix(realPath, filepath.Clean(uploadDir)) {
			http.Error(w, "Invalid file path", http.StatusForbidden)
			return
		}

		file, err := os.Open(realPath)
		if err != nil {
			http.Error(w, "File not found", http.StatusNotFound)
			return
		}
		defer file.Close()

		// Never sniff / execute: always serve as a download blob.
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Disposition", "attachment")

		fileInfo, err := file.Stat()
		if err != nil {
			http.Error(w, "Unable to retrieve file information", http.StatusInternalServerError)
			return
		}

		http.ServeContent(w, r, fileInfo.Name(), fileInfo.ModTime(), file)
	})))

	fmt.Println("Server started on storage.app.local:8000")
	http.ListenAndServe(":8000", nil)
}

func serveHTML(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeFile(w, r, "index.html")
}

func handleUpload(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "http://app.local:3000")
	w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")

	if r.Method != "POST" {
		http.Error(w, "Invalid request method", http.StatusMethodNotAllowed)
		return
	}

	// 1 MB cap (tighter than before)
	r.Body = http.MaxBytesReader(w, r.Body, 1*1024*1024)
	uploadedFile, fileInfo, err := r.FormFile("uploaded_data")
	if err != nil {
		http.Error(w, "Unable to retrieve the uploaded file", http.StatusBadRequest)
		return
	}
	defer uploadedFile.Close()

	// Extension from a strict allow-list only
	ext := strings.ToLower(filepath.Ext(fileInfo.Filename))
	if _, ok := allowedExt[ext]; !ok {
		http.Error(w, "File type not allowed", http.StatusUnsupportedMediaType)
		return
	}

	// Read up to a bounded size and validate the magic bytes are a real image.
	buf, err := io.ReadAll(io.LimitReader(uploadedFile, 1*1024*1024))
	if err != nil {
		http.Error(w, "Failed to read uploaded file", http.StatusBadRequest)
		return
	}
	if !isAllowedImage(buf, ext) {
		http.Error(w, "File content does not match its extension", http.StatusUnsupportedMediaType)
		return
	}

	if err = os.MkdirAll(uploadDir, 0755); err != nil {
		http.Error(w, "Failed to create upload directory", http.StatusInternalServerError)
		return
	}

	// Random token + safe extension — the user filename is never reused.
	token := make([]byte, 16)
	if _, err = rand.Read(token); err != nil {
		http.Error(w, "Failed to generate filename", http.StatusInternalServerError)
		return
	}
	storedName := "img-" + hex.EncodeToString(token) + ext
	if err = os.WriteFile(filepath.Join(uploadDir, storedName), buf, 0644); err != nil {
		http.Error(w, "Error saving file", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{"filename": storedName})
}

func isAllowedImage(data []byte, ext string) bool {
	if len(data) < 8 {
		return false
	}
	switch ext {
	case ".png":
		return bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n"))
	case ".jpg", ".jpeg":
		return bytes.HasPrefix(data, []byte("\xff\xd8\xff"))
	case ".gif":
		return bytes.HasPrefix(data, []byte("GIF87a")) || bytes.HasPrefix(data, []byte("GIF89a"))
	}
	return false
}
