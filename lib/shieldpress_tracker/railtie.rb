if defined?(Rails::Railtie)
  module ShieldPressTracker
    class Railtie < Rails::Railtie
      initializer "shieldpress_tracker.middleware" do |app|
        app.middleware.use ShieldPressTracker::Middleware if ShieldPress.configured?
      end
    end
  end
end

