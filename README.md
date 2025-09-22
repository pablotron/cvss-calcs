# cvss-calcs

Generate random [CVSS][] [v2][doc-v2], [v3][doc-v3], and [v4][doc-v4]
vector strings and calculate their scores.

Used to generate test cases for [polycvss][], a [Rust][] [CVSS][] vector
string library.

Scoring calculations scraped from the following [NVD][] [CVSS][]
calculators and modified to work in [Node.js][]:

- [NVD CVSS v2 calculator][v2-calc]
- [NVD CVSS v3 calculator][v3-calc]
- [NVD CVSS v4 calculator][v4-calc]

## Usage

Run tests:

```sh
node test.js <v2|v3|v4>
```

Generate test cases:

```sh
node random.js <v2|v3|v4> [COUNT]
```

You can also run the tests and generate test cases via [Podman][] or
[Docker][]:

```sh
# run v2 tests
$ podman run --rm -it -v .:/src/ -w /src node test.js v2

# generate 100 v3 test cases and write to v3-tests.json
$ podman run --rm -it -v .:/src/ -w /src node random.js v3 100 > v3-tests.json
```

## Examples

Run [CVSS v2][doc-v2] tests:

```sh
$ podman run --rm -it -v .:/src/ -w /src node test.js v2
```

Generate 100 random CVSS v3 test cases, score them, and write them as
[JSON][] to `v3-tests.json`:

```sh
$ podman run --rm -it -v .:/src node -w /src random.js v3 100 > v3-tests.json
```

Convert `v3-tests.json` to [Rust][] test cases for
`tests::scores::test_from_vector()` in `src/v3.rs`:

```sh
$ ruby v3-gen-tests.rb < v3-tests.json
```

[cvss]: https://www.first.org/cvss/
  "Common Vulnerability Scoring System (CVSS)"
[v2-calc]: https://nvd.nist.gov/vuln-metrics/cvss/v2-calculator
  "NVD CVSS v2 calculator"
[v3-calc]: https://nvd.nist.gov/vuln-metrics/cvss/v3-calculator
  "NVD CVSS v3 calculator"
[v4-calc]: https://nvd.nist.gov/site-scripts/cvss-v4-calculator-main/
  "NVD CVSS v4 calculator"
[podman]: https://podman.io/
  "Podman container management tool"
[docker]: https://docker.com/
  "Docker container management tool"
[doc-v2]: https://www.first.org/cvss/v2/guide
  "CVSS v2.0 Documentation"
[doc-v3]: https://www.first.org/cvss/v3-1/specification-document
  "CVSS v3.1 Specification"
[doc-v4]: https://www.first.org/cvss/v4-0/specification-document
  "Common Vulnerability Scoring System (CVSS) version 4.0 Specification"
[polycvss]: https://github.com/pablotron/polycvss
  "polycvss: Parse and score CVSS vector strings in Rust."
[node.js]: https://en.wikipedia.org/wiki/Node.js
  "Node.js: JavaScript runtime environment."
[nvd]: https://nvd.nist.gov/
  "National Vulnerability Database (NVD)"
[json]: https://en.wikipedia.org/wiki/JSON
  "JavaScript Object Notation"
[rust]: https://rust-lang.org/
  "Rust programming language."
