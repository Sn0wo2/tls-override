binary_name := env("BINARY_NAME", "tls-override")

lint:
    go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest run

lint-fix:
    go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest run --fix

test:
    if [ "$(go env CGO_ENABLED)" = 1 ]; then go test -race ./...; else go test ./...; fi

build:
    go build -mod=readonly -trimpath -ldflags "-s -w" -o {{quote(binary_name)}} ./cmd

clean:
    rm -f -- {{quote(binary_name)}} {{quote(binary_name + ".exe")}}

security:
    go run golang.org/x/vuln/cmd/govulncheck@latest ./...

ci: lint test security build

release:
    goreleaser release --clean

dry-release:
    goreleaser release --snapshot --clean
