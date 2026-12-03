# Testing

## Running

```sh
go test -cover .          # tests with coverage summary
go run ./scripts/check    # every gate, as CI and the factory run it
```

## Policy

- Statement coverage of the library (excluding `scripts/`) must stay at or above 80 %.
- Tests exercise the public API only, asserting all observable effects including return values, `errors.Is`, and error messages.
- `Example` functions are used to verify usage documentation and ensure `go test` validates output correctness.
- Tests are deterministic, require no network access, and avoid reliance on the wall clock or execution order.

## Layout

- `<file>_test.go` contains unit tests for the corresponding implementation file.
- `testdata/` holds fixtures covering specific rules, including positive cases (finding present) and negative cases (clean code) for each of the 7 rules (`SK009-R01` through `SK009-R07`) and the `empty-repo` condition.