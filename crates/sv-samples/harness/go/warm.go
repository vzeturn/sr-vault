// Fills the caches of the image, so that the samples build without a network.
package main

import (
	_ "crypto/tls"
	_ "database/sql"
	_ "encoding/json"
	_ "net/http"
	_ "os/exec"

	_ "github.com/aws/aws-sdk-go-v2/aws"
	_ "github.com/aws/aws-sdk-go-v2/config"
	_ "github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5"
	_ "github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "github.com/microsoft/go-mssqldb"
	_ "golang.org/x/crypto/ssh"
)

func main() {}
