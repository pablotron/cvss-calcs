#!/usr/bin/env ruby
# frozen_string_literal:true

#
# v3-gen-tests.rb: read JSON produced by "random.js" from stdin and
# write Rust test cases for `tests::scores::test_from_vector()` to
# stdout.
#
# Works for v2 and v3 test cases, but *not* for v4 test cases, because
# v4 test cases have a macrovector and no temporal or environmental
# scores.
#
# Usage:
#   $ ./v3-gen-tests.rb < path/to/v3-tests.json > v3-tests.rs
#

require 'json'
require 'openssl'

# row template
T = "(
  \"%s\", // test name
  \"%s\", // vec
  Scores {
    base: Score::from(%s), // exp base score
    temporal: %s, // exp temporal score
    environmental: %s, // exp environmental score
  }, // exp
)"

# convert optional float to Option<Score>
def maybe(v)
  v ? "Some(Score::from(#{v.to_f}))" : 'None'
end

# calculate shake128 hash of value and get the first 8 characters.
# used to generate the test case name
def hash(s)
  OpenSSL::Digest.hexdigest('shake128', s)[..7]
end

# read json from stdin, print test casess to stdout
puts(JSON(STDIN.read).map { |row|
  vec = row['v']
  name = '%s %1.1f' % [hash(vec), row['s']['score'].to_f]
  T % [name, vec, row['s']['base'].to_f, maybe(row['s']['temp']), maybe(row['s']['env'])]
}.join(', '))
