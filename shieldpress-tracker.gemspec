require_relative "lib/shieldpress_tracker/version"

Gem::Specification.new do |spec|
  spec.name = "shieldpress-tracker"
  spec.version = ShieldPressTracker::VERSION
  spec.authors = ["ShieldPress"]
  spec.email = ["hello@shieldpress.net"]
  spec.summary = "Monitoring, performance and security SDK for Ruby applications"
  spec.homepage = "https://shieldpress.net"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 2.7.0"
  spec.files = Dir["lib/**/*", "README.md", "CHANGELOG.md", "LICENSE"]
  spec.require_paths = ["lib"]
  spec.metadata["source_code_uri"] = "https://github.com/vithanhlam/ShieldPress-Tracker-Ruby-Gem"
  spec.metadata["changelog_uri"] = "https://github.com/vithanhlam/ShieldPress-Tracker-Ruby-Gem/blob/main/CHANGELOG.md"
  spec.metadata["rubygems_mfa_required"] = "true"
end
