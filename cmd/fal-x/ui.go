package main

import _ "embed"

//go:embed ui.html
var uiHTML []byte

// serveUIHTML returns the embedded single-page dashboard served at / and /ui.
func serveUIHTML() []byte { return uiHTML }
