//go:build !windows

package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
)

func readHiddenPassphrase(prompt string, stderr io.Writer) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", fmt.Errorf("terminal interativo não disponível (%v)", err)
	}
	defer tty.Close()

	fmt.Fprint(stderr, prompt)

	disableEcho := exec.Command("stty", "-echo")
	disableEcho.Stdin = tty
	if err := disableEcho.Run(); err != nil {
		return "", fmt.Errorf("não foi possível ocultar entrada no terminal: %w", err)
	}
	defer func() {
		enableEcho := exec.Command("stty", "echo")
		enableEcho.Stdin = tty
		_ = enableEcho.Run()
		fmt.Fprintln(stderr)
	}()

	reader := bufio.NewReader(tty)
	line, readErr := reader.ReadString('\n')
	if readErr != nil && readErr != io.EOF {
		return "", readErr
	}
	return strings.TrimRight(line, "\r\n"), nil
}
