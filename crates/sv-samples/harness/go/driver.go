package main

import (
	"context"
@cert 	"crypto/tls"
@cert 	"crypto/x509"
@db,rot 	"database/sql"
@ssh 	"encoding/base64"
	"fmt"
@api 	"io"
@api 	"net/http"
	"os"
@rot 	"os/exec"
@ssh
@ssh 	"golang.org/x/crypto/ssh"
)

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

@rot func tell(what string) {
@rot 	check(exec.Command("sh", "-c", os.Getenv(what)).Run())
@rot }

@db,rot var db *sql.DB

func show(ctx context.Context) error {
@db,once 	db, err := OpenDatabase(ctx)
@db,once 	check(err)
@db,once 	defer db.Close()
@db 	var text string
@db 	if err := db.QueryRowContext(ctx, os.Getenv("SQL")).Scan(&text); err != nil {
@db 		return err
@db 	}
@api 	return print(CallAPI(ctx))
@db 	return print(text)
@value,once 	return print(sample(ctx))
@value,rot 	return print(sample(ctx, false))
}

@db func print(text string) error {
@api func print(value *http.Response, err error) error {
@cert func print(value tls.Certificate, err error) error {
@ssh func print(value ssh.Signer, err error) error {
@fields func print(value map[string]string, err error) error {
@api|value 	check(err)
@api 	defer value.Body.Close()
@api 	body, err := io.ReadAll(value.Body)
@api 	check(err)
@api 	text := string(body)
@api 	if value.StatusCode != http.StatusOK {
@api 		text = "refused"
@api 	}
@cert 	leaf, err := x509.ParseCertificate(value.Certificate[0])
@cert 	check(err)
@cert 	text := leaf.Subject.String()
@ssh 	text := base64.StdEncoding.EncodeToString(value.PublicKey().Marshal())
@fields 	text, end := "", ""
@fields 	for name, field := range value {
@fields 		text, end = text+end+name+"\t"+field, "\n"
@fields 	}
	fmt.Println("==\n" + text)
	return nil
}

@cert var sample = LoadCertificate
@ssh var sample = LoadKey
@fields var sample = ReadFields

func main() {
	ctx := context.Background()
@db,rot 	db = OpenDatabase()
@db,rot 	defer db.Close()
@db,rot 	// Each statement signs in again.
@db,rot 	db.SetMaxIdleConns(-1)
	check(show(ctx))
@rot 	check(show(ctx))
@rot 	tell("ROTATE")
@rot 	check(show(ctx))
@rot,value 	check(print(sample(ctx, true)))
@rot,signs 	tell("BREAK")
@rot,signs 	if err := show(ctx); err != nil {
@rot,signs 		fmt.Fprintln(os.Stderr, err)
@rot,signs 		fmt.Println("==\nrefused")
@rot,signs 	}
}
