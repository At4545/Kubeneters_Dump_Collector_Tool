package handlers

import (
"io/fs"
"net/http"
)

// StaticFileServer returns an http.Handler that serves static files from the given filesystem.
func StaticFileServer(fsys fs.FS) http.Handler {
return http.FileServer(http.FS(fsys))
}


