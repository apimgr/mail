package i2p

import (
	"bufio"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

var i2pBase64 = base64.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~")

func samHello(conn net.Conn, timeout time.Duration) error {
	line, err := samExchange(conn, "HELLO VERSION MIN=3.1 MAX=3.3", timeout)
	if err != nil {
		return err
	}
	if !strings.Contains(line, "RESULT=OK") {
		if strings.Contains(line, "RESULT=NOVERSION") {
			return errors.New("SAM 3.1 or newer is required")
		}
		return errors.New("SAM HELLO rejected")
	}
	return nil
}

func samExchange(conn net.Conn, command string, timeout time.Duration) (string, error) {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return "", err
	}
	if _, err := conn.Write([]byte(command + "\n")); err != nil {
		return "", err
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return "", err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func parsePrivateDestination(reply string) (string, error) {
	fields := strings.Fields(reply)
	if len(fields) < 2 || fields[0] != "DEST" || fields[1] != "REPLY" {
		return "", errors.New("DEST GENERATE rejected")
	}
	for _, field := range fields[1:] {
		if strings.HasPrefix(field, "RESULT=") && field != "RESULT=OK" {
			return "", errors.New("DEST GENERATE rejected")
		}
		if strings.HasPrefix(field, "PRIV=") {
			value := strings.TrimPrefix(field, "PRIV=")
			if _, err := destinationBytes(value); err != nil {
				return "", fmt.Errorf("invalid generated destination: %w", err)
			}
			return value, nil
		}
	}
	return "", errors.New("DEST GENERATE omitted private destination")
}

func destinationBytes(priv string) ([]byte, error) {
	if strings.Contains(priv, "=") && len(priv)%4 != 0 {
		return nil, errors.New("invalid I2P base64 padding")
	}
	decoded, err := i2pBase64.DecodeString(priv)
	if err != nil {
		return nil, fmt.Errorf("invalid I2P base64: %w", err)
	}
	if len(decoded) < 387 {
		return nil, errors.New("destination key is too short")
	}
	certLen := int(binary.BigEndian.Uint16(decoded[385:387]))
	end := 387 + certLen
	if end > len(decoded) {
		return nil, errors.New("destination certificate length is invalid")
	}
	return decoded[:end], nil
}

func destinationAddress(priv string) (string, error) {
	destination, err := destinationBytes(priv)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(destination)
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:])
	return strings.ToLower(encoded) + ".b32.i2p", nil
}
