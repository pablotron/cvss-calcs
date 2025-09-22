#!/usr/bin/env ruby
# frozen_string_literal:true

#
# v3-gen-tests.rb: read JSON produced by "random.js" from stdin and
# write test cases for `tests::scores::test_from_vector()` on stdout.
#
# Usage:
#   ./v3-gen-tests.rb < path/to/v3-tests.json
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

# generate test name from vector and final score
def hash(s)
  OpenSSL::Digest.hexdigest('shake128', s)[..7]
end

# read json from stdin, generate tests, print to stdout
puts(JSON(STDIN.read).map { |row|
  vec = row['v']
  name = '%s %1.1f' % [hash(vec), row['s']['score'].to_f]
  T % [name, vec, row['s']['base'].to_f, maybe(row['s']['temp']), maybe(row['s']['env'])]
}.join(', '))
