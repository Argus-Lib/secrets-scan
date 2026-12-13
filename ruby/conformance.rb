# frozen_string_literal: true
require "json"
require_relative "argus_secrets"
v = JSON.parse(File.read(ARGV[0]))
fails = 0
v["cases"].each do |c|
  found = ArgusSecrets.scan(c["text"])
  c["expect"].each { |w| (puts "  FAIL #{c['name']} #{w}"; fails += 1) unless found.include?(w) }
  (puts "  FAIL fp #{c['name']}"; fails += 1) if c["expect"].empty? && !found.empty?
end
v["entropy"].each { |e| (puts "  FAIL entropy"; fails += 1) if (ArgusSecrets.shannon_entropy(e["text"]) - e["entropy"]).abs > 0.001 }
puts fails.zero? ? "SECRETS-SCAN (ruby): all passed" : "SECRETS-SCAN (ruby): #{fails} failures"
exit(fails.zero? ? 0 : 1)
