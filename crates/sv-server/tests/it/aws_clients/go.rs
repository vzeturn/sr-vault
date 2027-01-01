//! AWS SDK for Go v2 and aws-secretsmanager-caching-go.
use super::{Bench, CACHE, LIFECYCLE};

const DOCKERFILE: &str = r#"
FROM golang:1.26-trixie@sha256:b2c8c53becd3d01a624909c470eb30447fd04bbdd6785b24dfc6ec9842f73045
WORKDIR /app
COPY go.mod main.go ./
RUN go mod tidy && go build -o app .
COPY ca.pem /ca.pem
CMD ["/app/app"]
"#;

const HELPERS: &str = r#"
var in = bufio.NewReader(os.Stdin)

func ask(line string) string {
	fmt.Println(line)
	answer, _ := in.ReadString('\n')
	return strings.TrimSpace(answer)
}

func test(name string, check func() (bool, error)) {
	ok, err := check()
	switch {
	case err != nil:
		fmt.Println("@no", name, strings.ReplaceAll(err.Error(), "\n", " "))
	case ok:
		fmt.Println("@ok", name)
	default:
		fmt.Println("@no", name)
	}
}
"#;

const PROGRAM: &str = r#"
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	sm "github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/aws/smithy-go"
)
«HELPERS»
func main() {
	ctx := context.Background()
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		panic(err)
	}
	client := sm.NewFromConfig(cfg)
	p := os.Getenv("PREFIX")
	a := p + "a"
	var v1, v2 string
	fmt.Println("@version aws-sdk-go-v2/service/secretsmanager v1.53.6")
	get := func(in sm.GetSecretValueInput) (string, error) {
		in.SecretId = &a
		out, err := client.GetSecretValue(ctx, &in)
		if err != nil {
			return "", err
		}
		return aws.ToString(out.SecretString), nil
	}
	is := func(want string, in sm.GetSecretValueInput) (bool, error) {
		got, err := get(in)
		return got == want, err
	}
	describe := func() (*sm.DescribeSecretOutput, error) {
		return client.DescribeSecret(ctx, &sm.DescribeSecretInput{SecretId: &a})
	}
	test("create", func() (bool, error) {
		out, err := client.CreateSecret(ctx, &sm.CreateSecretInput{
			Name: &a, SecretString: aws.String("v1"), Description: aws.String("made up")})
		if err != nil {
			return false, err
		}
		v1 = *out.VersionId
		for _, n := range []string{"b", "c"} {
			if _, err := client.CreateSecret(ctx, &sm.CreateSecretInput{
				Name: aws.String(p + n), SecretString: aws.String(n)}); err != nil {
				return false, err
			}
		}
		return true, nil
	})
	test("get", func() (bool, error) { return is("v1", sm.GetSecretValueInput{}) })
	test("put", func() (bool, error) {
		out, err := client.PutSecretValue(ctx, &sm.PutSecretValueInput{SecretId: &a, SecretString: aws.String("v2")})
		if err != nil {
			return false, err
		}
		v2 = *out.VersionId
		return is("v2", sm.GetSecretValueInput{})
	})
	test("version_stage", func() (bool, error) {
		ok, err := is("v1", sm.GetSecretValueInput{VersionStage: aws.String("AWSPREVIOUS")})
		if !ok || err != nil {
			return ok, err
		}
		return is("v1", sm.GetSecretValueInput{VersionId: &v1})
	})
	test("describe", func() (bool, error) {
		d, err := describe()
		if err != nil {
			return false, err
		}
		return *d.Name == a && aws.ToString(d.Description) == "made up" && len(d.VersionIdsToStages) >= 2, nil
	})
	test("list_pages_filter", func() (bool, error) {
		pages := sm.NewListSecretsPaginator(client, &sm.ListSecretsInput{MaxResults: aws.Int32(1),
			Filters: []types.Filter{{Key: types.FilterNameStringTypeName, Values: []string{p}}}})
		names, count := map[string]bool{}, 0
		for pages.HasMorePages() {
			page, err := pages.NextPage(ctx)
			if err != nil {
				return false, err
			}
			count++
			for _, s := range page.SecretList {
				names[*s.Name] = true
			}
		}
		return len(names) == 3 && names[a] && names[p+"b"] && names[p+"c"] && count >= 3, nil
	})
	test("update_stage", func() (bool, error) {
		if _, err := client.UpdateSecretVersionStage(ctx, &sm.UpdateSecretVersionStageInput{SecretId: &a,
			VersionStage: aws.String("AWSCURRENT"), MoveToVersionId: &v1, RemoveFromVersionId: &v2}); err != nil {
			return false, err
		}
		return is("v1", sm.GetSecretValueInput{})
	})
	test("tags", func() (bool, error) {
		has := func() (bool, error) {
			d, err := describe()
			if err != nil {
				return false, err
			}
			for _, t := range d.Tags {
				if *t.Key == "env" && *t.Value == "test" {
					return true, nil
				}
			}
			return false, nil
		}
		if _, err := client.TagResource(ctx, &sm.TagResourceInput{SecretId: &a,
			Tags: []types.Tag{{Key: aws.String("env"), Value: aws.String("test")}}}); err != nil {
			return false, err
		}
		with, err := has()
		if err != nil {
			return false, err
		}
		if _, err := client.UntagResource(ctx, &sm.UntagResourceInput{SecretId: &a, TagKeys: []string{"env"}}); err != nil {
			return false, err
		}
		still, err := has()
		return with && !still, err
	})
	test("delete_window", func() (bool, error) {
		d, err := client.DeleteSecret(ctx, &sm.DeleteSecretInput{SecretId: &a, RecoveryWindowInDays: aws.Int64(7)})
		if err != nil {
			return false, err
		}
		days := time.Until(*d.DeletionDate).Hours() / 24
		_, err = get(sm.GetSecretValueInput{})
		var invalid *types.InvalidRequestException
		return days > 6.9 && days < 7.1 && errors.As(err, &invalid), nil
	})
	test("restore", func() (bool, error) {
		if _, err := client.RestoreSecret(ctx, &sm.RestoreSecretInput{SecretId: &a}); err != nil {
			return false, err
		}
		return is("v1", sm.GetSecretValueInput{})
	})
	test("batch_get", func() (bool, error) {
		out, err := client.BatchGetSecretValue(ctx, &sm.BatchGetSecretValueInput{SecretIdList: []string{a, p + "b", p + "c"}})
		if err != nil {
			return false, err
		}
		return len(out.SecretValues) == 3, nil
	})
	test("access_denied", func() (bool, error) {
		other := sm.NewFromConfig(cfg, func(o *sm.Options) {
			o.Credentials = credentials.NewStaticCredentialsProvider(os.Getenv("APP_KEY_ID"), os.Getenv("APP_SECRET_KEY"), "")
		})
		_, err := other.PutSecretValue(ctx, &sm.PutSecretValueInput{SecretId: &a, SecretString: aws.String("no")})
		var api smithy.APIError
		return errors.As(err, &api) && api.ErrorCode() == "AccessDeniedException", nil
	})
	test("not_found", func() (bool, error) {
		_, err := client.GetSecretValue(ctx, &sm.GetSecretValueInput{SecretId: aws.String(p + "none")})
		var missing *types.ResourceNotFoundException
		return errors.As(err, &missing), nil
	})
	test("throttle_retry", func() (bool, error) {
		before, _ := strconv.Atoi(ask("@requests"))
		for i := 0; i < 60; i++ {
			if _, err := describe(); err != nil {
				return false, err
			}
		}
		after, _ := strconv.Atoi(ask("@requests"))
		fmt.Println("requests for 60 calls:", after-before)
		return after-before > 60, nil
	})
}
"#;

const CACHE_PROGRAM: &str = r#"
package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	sm "github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-secretsmanager-caching-go/v2/secretcache"
)
«HELPERS»
func main() {
	ctx := context.Background()
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		panic(err)
	}
	client := sm.NewFromConfig(cfg)
	name := os.Getenv("PREFIX") + "k"
	fmt.Println("@version aws-secretsmanager-caching-go/v2 v2.3.0")
	if _, err := client.CreateSecret(ctx, &sm.CreateSecretInput{Name: &name, SecretString: aws.String("v1")}); err != nil {
		panic(err)
	}
	cache, err := secretcache.New(func(c *secretcache.Cache) {
		c.Client = client
		c.CacheConfig.CacheItemTTL = int64(5 * time.Second)
	})
	if err != nil {
		panic(err)
	}
	test("cache_hit", func() (bool, error) {
		first, err := cache.GetSecretString(name)
		if err != nil {
			return false, err
		}
		before := ask("@requests")
		second, err := cache.GetSecretString(name)
		return first == "v1" && second == "v1" && before == ask("@requests"), err
	})
	test("cache_refresh", func() (bool, error) {
		ask("@put " + name + " v2")
		time.Sleep(7 * time.Second)
		got, err := cache.GetSecretString(name)
		return got == "v2", err
	})
}
"#;

const SDK: &str = "github.com/aws/aws-sdk-go-v2/config v1.34.6\n\
    github.com/aws/aws-sdk-go-v2/service/secretsmanager v1.53.6\n";

async fn run(name: &str, program: &str, more: &str, expect: &[&str]) {
    let program = program.replace("«HELPERS»", HELPERS);
    let module = format!("module app\n\ngo 1.26\n\nrequire (\n{SDK}{more})\n");
    let files = [
        ("Dockerfile", DOCKERFILE),
        ("go.mod", module.as_str()),
        ("main.go", program.as_str()),
    ];
    Bench::new().await.check(name, &files, expect).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "real run in a container, see docs/manual/aws-clients.md"]
async fn go_sdk() {
    run("go", PROGRAM, "", LIFECYCLE).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "real run in a container, see docs/manual/aws-clients.md"]
async fn go_cache() {
    let caching = "github.com/aws/aws-secretsmanager-caching-go/v2 v2.3.0\n";
    run("go-cache", CACHE_PROGRAM, caching, CACHE).await;
}
