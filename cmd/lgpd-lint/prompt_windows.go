//go:build windows

package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/signal"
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

	restore := func() {
		_, _, _ = procSetConsoleMode.Call(uintptr(handle), uintptr(mode))
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	doneCh := make(chan struct{})
	go func() {
		select {
		case <-sigCh:
			restore()
			fmt.Fprintln(stderr)
			os.Exit(130)
		case <-doneCh:
		}
	}()
	defer func() {
		signal.Stop(sigCh)
		close(doneCh)
	}()

	newMode := mode &^ enableEchoInput
	if r2, _, setErr := procSetConsoleMode.Call(uintptr(handle), uintptr(newMode)); r2 == 0 {
		return "", fmt.Errorf("não foi possível ocultar entrada no console (%v)", setErr)
	}
	defer func() {
		restore()
		fmt.Fprintln(stderr)
	}()

	fmt.Fprint(stderr, prompt)
	reader := bufio.NewReader(os.Stdin)
	line, readErr := reader.ReadString('\n')
	if readErr != nil && readErr != io.EOF {
		return "", readErr
	}
	return strings.TrimRight(line, "\r\n"), nil
}
