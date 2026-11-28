//go:build tools

// Package tools pins build tools: gomobile bind needs golang.org/x/mobile/bind.
package tools

import _ "golang.org/x/mobile/bind"
