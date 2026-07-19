require "shieldpress_tracker"

tracker = ShieldPressTracker::Tracker.new(api_key: "key", site_id: "auto")
raise "site_id was not preserved" unless tracker.config.site_id == "auto"
raise "API key leaked from config" unless tracker.config.api_key == "key"

puts "Ruby installed-package smoke test: OK"
