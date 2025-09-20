# cvss-calcs

CVSS v2, v3, and v4 JavaScript calculators from the NVD and FiRST pages
and reformatted to run via Node.

Used to generate random test vectors for other calculator
implementations.

## Usage

Run CVSS v4 tests:

```
podman run --rm -it -v .:/src/ -w /src node run-tests.js v4
```

Generate 100 random CVSS v4 test vectors and write them to `tests.json`:

```
podman run --rm -it -v .:/src node -w /src random.js v4 100 > tests.json
```
