package safefs

import (
	"errors"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
)

func TestReadRegularFile(t *testing.T) {
	m := fstest.MapFS{"var/www/a/.env": {Data: []byte("APP_ENV=prod")}}
	b, err := ReadFile(m, "var/www/a/.env", 1024)
	if err != nil || string(b) != "APP_ENV=prod" {
		t.Fatalf("got %q %v", b, err)
	}
}

func TestRefusesSymlinkedFile(t *testing.T) {
	m := fstest.MapFS{"etc/shadow": {Data: []byte("root:x")}, "var/www/a/composer.json": {Data: []byte("../../../etc/shadow"), Mode: fs.ModeSymlink}}
	if _, err := ReadFile(m, "var/www/a/composer.json", 1024); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("want ErrUnsafe, got %v", err)
	}
}

func TestRefusesSymlinkedParent(t *testing.T) {
	m := fstest.MapFS{"etc/x/.env": {Data: []byte("x")}, "var/www/a": {Data: []byte("../../etc/x"), Mode: fs.ModeSymlink}}
	if _, err := ReadFile(m, "var/www/a/.env", 1024); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("want ErrUnsafe, got %v", err)
	}
}

func TestRefusesNamedPipe(t *testing.T) {
	m := fstest.MapFS{"var/www/a/.env": {Mode: fs.ModeNamedPipe}}
	if _, err := ReadFile(m, "var/www/a/.env", 1024); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("want ErrUnsafe, got %v", err)
	}
}

func TestRefusesOversizedFile(t *testing.T) {
	m := fstest.MapFS{"var/www/a/composer.lock": {Data: []byte(strings.Repeat("x", 2048))}}
	if _, err := ReadFile(m, "var/www/a/composer.lock", 1024); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
}

func TestIsRealDir(t *testing.T) {
	m := fstest.MapFS{"var/www/a/uploads/x.jpg": {}, "var/www/b/uploads": {Data: []byte("/"), Mode: fs.ModeSymlink}}
	if !IsRealDir(m, "var/www/a/uploads") || IsRealDir(m, "var/www/b/uploads") {
		t.Fatal("symlinked directory must not count as a real directory")
	}
}
