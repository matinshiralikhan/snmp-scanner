.PHONY: help build test clean deps

# Variables
APP_NAME := snmp-scanner
BINARY_NAME := snmp-scanner
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
BUILD_TIME := $(shell date -u '+%Y-%m-%d_%H:%M:%S')
LDFLAGS := -ldflags "-X main.Version=${VERSION} -X main.BuildTime=${BUILD_TIME}"

# Default target
help: ## Show this help message
	@echo "SNMP Scanner - Available Commands:"
	@echo ""
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

# Build targets
build: ## Build the SNMP scanner
	@echo "Building ${APP_NAME}..."
	@mkdir -p bin
	go build ${LDFLAGS} -o bin/${BINARY_NAME} .

build-linux: ## Build for Linux
	@echo "Building ${APP_NAME} for Linux..."
	@mkdir -p bin
	GOOS=linux GOARCH=amd64 go build ${LDFLAGS} -o bin/${BINARY_NAME}-linux .

build-windows: ## Build for Windows
	@echo "Building ${APP_NAME} for Windows..."
	@mkdir -p bin
	GOOS=windows GOARCH=amd64 go build ${LDFLAGS} -o bin/${BINARY_NAME}.exe .

build-all: build build-linux build-windows ## Build for all platforms

# Development targets
dev: ## Run in development mode
	@echo "Starting SNMP scanner..."
	@go run .

# Testing targets
test: ## Run tests
	@echo "Running tests..."
	@go test -v ./...

test-coverage: ## Run tests with coverage
	@echo "Running tests with coverage..."
	@go test -v -coverprofile=coverage.out ./...
	@go tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report generated: coverage.html"

test-bench: ## Run benchmark tests
	@echo "Running benchmark tests..."
	@go test -bench=. ./...

# Code quality targets
lint: ## Run linter
	@echo "Running linter..."
	@golangci-lint run

format: ## Format code
	@echo "Formatting code..."
	@go fmt ./...
	@goimports -w .

# Utility targets
clean: ## Clean build artifacts
	@echo "Cleaning build artifacts..."
	@rm -rf bin/
	@rm -rf coverage.out coverage.html
	@go clean -cache -modcache

deps: ## Download dependencies
	@echo "Downloading dependencies..."
	@go mod download
	@go mod tidy

deps-update: ## Update dependencies
	@echo "Updating dependencies..."
	@go get -u ./...
	@go mod tidy

# MIB management targets
mib-compile: ## Compile MIB files
	@echo "Compiling MIB files..."
	@echo "Note: This requires snmptranslate to be installed"

# Helpers
version: ## Show version information
	@echo "Version: ${VERSION}"
	@echo "Build Time: ${BUILD_TIME}"

status: ## Show project status
	@echo "Project: ${APP_NAME}"
	@echo "Version: ${VERSION}"
	@echo "Go Version: $(shell go version)"
	@echo "Git Branch: $(shell git branch --show-current 2>/dev/null || echo "unknown")"
	@echo "Git Commit: $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")"

# Default target
.DEFAULT_GOAL := help
