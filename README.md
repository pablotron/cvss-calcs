# cvss-calcs

CVSS v2, v3, and v4 JavaScript calculators from the NVD and FiRST pages
and reformatted to run via Node.

Used to generate random test vectors for other calculator
implementations.

## Usage

Run CVSS v3 tests:

```sh
podman run --rm -it -v .:/src/ -w /src node run-tests.js v3
```

Generate 100 random CVSS v3 test vectors, score them, and write them as
JSON to `v3-tests.json`:

```sh
$ podman run --rm -it -v .:/src node -w /src random.js v3 100 > v3-tests.json
```

Convert `v3-tests.json` to Rust test cases for
`tests::scores::test_from_vector()` in `src/v3.rs`:

```sh
$ ruby v3-gen-tests.rb < v3-tests.json
```

Run CVSS v4 tests:

```sh
$ podman run --rm -it -v .:/src/ -w /src node run-tests.js v4
```

Generate 100 random CVSS v4 test vectors, score them, and write them as
JSON to `v4-tests.json`:

```
$ podman run --rm -it -v .:/src node -w /src random.js v4 100 > tests.json
```
