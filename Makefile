BIN := bin/concord-plugin-aws-remediator

.PHONY: build vet tidy clean

build: tidy
	mkdir -p bin
	go build -o $(BIN) ./cmd/concord-plugin-aws-remediator

vet:
	go vet ./...

tidy:
	go mod tidy

clean:
	rm -rf bin
