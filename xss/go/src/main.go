package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"path/filepath"
	"encoding/json"
)

const uploadDir = "/app/src/uploads"

var mimeTypes = map[string]string{
	".html":  "text/html",
	".json":  "application/json",
	".jpg":   "image/jpeg",
	".jpeg":  "image/jpeg",
	".png":   "image/png",
}

func main() {
	if _, err := os.Stat(uploadDir); os.IsNotExist(err) {
		os.Mkdir(uploadDir, 0755)
	}
	http.HandleFunc("/", serveHTML)
	http.HandleFunc("/upload", handleUpload)
	http.Handle("/uploads/", http.StripPrefix("/uploads/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		filePath := filepath.Join(uploadDir, r.URL.Path)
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

		fileInfo, err := file.Stat()
		if err != nil {
			http.Error(w, "Unable to retrieve file information", http.StatusInternalServerError)
			return
		}

		contentType := getContentType(fileInfo.Name())
		w.Header().Set("Content-Type", contentType)

		http.ServeContent(w, r, fileInfo.Name(), fileInfo.ModTime(), file)
	})))

	fmt.Println("Server started on storage.app.local:8000")
	http.ListenAndServe(":8000", nil)
}

func serveHTML(w http.ResponseWriter, r *http.Request) {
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

	uploadedFile, fileInfo, err := r.FormFile("uploaded_data")
	if err != nil {
		http.Error(w, "Unable to retrieve the uploaded file", http.StatusBadRequest)
		return
	}
	defer uploadedFile.Close()

	if fileInfo.Size > 10*1024*1024 {
		http.Error(w, "File too large", http.StatusRequestEntityTooLarge)
		return
	}

	err = os.MkdirAll(uploadDir, 0755)
	if err != nil {
		http.Error(w, "Failed to create upload directory", http.StatusInternalServerError)
		fmt.Println("Failed to create upload directory:", err)
		return
	}

	tempFile, err := os.CreateTemp(uploadDir, fileInfo.Filename)
	if err != nil {
		http.Error(w, "Failed to create temporary file", http.StatusInternalServerError)
		fmt.Println("Failed to create temporary file:", err)
		return
	}
	defer tempFile.Close()

	_, err = io.Copy(tempFile, uploadedFile)
	if err != nil {
		http.Error(w, "Error saving file", http.StatusInternalServerError)
		fmt.Println("Error saving file:", err)
		return
	}
	fileName := filepath.Base(tempFile.Name())
	
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{"filename": fileName})
}

func getContentType(filename string) string {
	ext := strings.ToLower(getFileExtension(filename))
	if contentType, exists := mimeTypes[ext]; exists {
		return contentType
	}
	return "image/png"
}

func getFileExtension(filename string) string {
	ext := strings.ToLower(filename)
	extIndex := strings.LastIndex(ext, ".")
	if extIndex == -1 {
		return ""
	}
	return ext[extIndex:]
}