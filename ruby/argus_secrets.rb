# frozen_string_literal: true
module ArgusSecrets
  RULES = [
    ["AWS_ACCESS_KEY", /\bAKIA[0-9A-Z]{16}\b/],
    ["GITHUB_TOKEN", /\bgh[pousr]_[A-Za-z0-9]{36,}\b/],
    ["SLACK_TOKEN", /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/],
    ["GOOGLE_API_KEY", /\bAIza[0-9A-Za-z_-]{35}\b/],
    ["PRIVATE_KEY_BLOCK", /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/],
    ["JWT", /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/],
    ["STRIPE_KEY", /\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b/],
    ["BEARER_AUTH", /\bBearer\s+[A-Za-z0-9._~+\/-]{20,}=*/i],
  ].freeze
  module_function
  def scan(text)
    RULES.select { |_, re| text.match?(re) }.map(&:first)
  end
  def shannon_entropy(s)
    return 0.0 if s.empty?
    counts = Hash.new(0); s.each_char { |c| counts[c] += 1 }
    counts.values.sum { |c| p = c.to_f / s.length; -p * Math.log2(p) }
  end
end
