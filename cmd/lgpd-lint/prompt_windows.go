//go:build windows

package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

const enableEchoInput = 0x0004

var (
	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode = kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode = kernel32.NewProc("SetConsoleMode")
)

func readHiddenPassphrase(prompt string, stderr io.Writer) (string, error) {
	handle := syscall.Handle(os.Stdin.Fd())
	var mode uint32
	r1, _, err := procGetConsoleMode.Call(uintptr(handle), uintptr(unsafe.Pointer(&mode)))
	if r1 == 0 {
		return "", fmt.Errorf("terminal interativo não disponível (%v)", err)
	}

	fmt.Fprint(stderr, prompt)
	newMode := mode &^ enableEchoInput
	procSetConsoleMode.Call(uintptr(handle), uintptr(newMode))
	defer func() {
		procSetConsoleMode.Call(uintptr(handle), uintptr(mode))
		fmt.Fprintln(stderr)
	}()

	reader := bufio.NewReader(os.Stdin)
	line, readErr := reader.ReadString('\n')
	if readErr != nil && readErr != io.EOF {
		return "", readErr
	}
	return strings.TrimRight(line, "\r\n"), nil
}
