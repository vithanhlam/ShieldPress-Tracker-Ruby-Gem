require_relative "shieldpress_tracker/version"
require_relative "shieldpress_tracker/tracker"
require_relative "shieldpress_tracker/middleware"

module ShieldPress
  class << self
    def init(**config); @instance&.stop(flush: false); @instance = ShieldPressTracker::Tracker.new(config).start end
    def instance; @instance || raise("ShieldPress.init must be called first") end
    def configured?; !@instance.nil? end
  end
end

require_relative "shieldpress_tracker/railtie" if defined?(Rails::Railtie)

