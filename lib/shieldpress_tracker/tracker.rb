require "uri"
require_relative "config"
require_relative "collectors"
require_relative "reporter"

module ShieldPressTracker
  class Tracker
    attr_reader :config, :http_collector, :error_collector, :security_collector
    def initialize(config = {})
      @config = Config.new(config); @http_collector = HttpCollector.new
      @error_collector = ErrorCollector.new(@config.max_error_buffer); @security_collector = SecurityCollector.new(@config.max_security_buffer)
      @reporter = Reporter.new(@config.api_url, @config.api_key, @config.debug); @stopped = false; @last_audit = Time.at(0)
    end
    def start
      return self if @thread&.alive?
      @stopped = false
      @thread = Thread.new do
        Thread.current.name = "shieldpress-reporter" if Thread.current.respond_to?(:name=)
        until @stopped; sleep(@config.report_interval.to_i); flush unless @stopped; end
      end
      @thread.abort_on_exception = false
      self
    end
    def stop(flush: true); @stopped = true; @thread&.kill; self.flush if flush; self end
    def ignored?(path)
      path = URI.parse(path).path rescue path
      @config.ignore_paths.any? { |pattern| pattern.end_with?("/*") ? path.start_with?(pattern[0..-2]) : path == pattern }
    end
    def record_request(path:, method: "GET", status_code: 200, duration_ms: 0)
      @http_collector.record(path: path, method: method, status_code: status_code, duration_ms: duration_ms) if @config.http_tracking && !ignored?(path)
    end
    def analyze_request(url:, method: "GET", headers: {}, body: nil, ip: nil, query: nil)
      @security_collector.analyze(url: url, method: method, headers: headers, body: body, ip: ip, query: query) if @config.security_tracking && !ignored?(url)
    end
    def capture_error(error, meta = {}); @error_collector.capture(error, meta) if @config.error_tracking end
    def record_auth_failure(ip: nil, url: nil, method: nil, reason: nil)
      @security_collector.record(type: :auth_failure, severity: :medium, message: "Authentication failed#{reason ? ": #{reason}" : ""}", ip: ip, url: url, method: method)
    end
    def record_rate_limit(ip: nil, url: nil, method: nil, limit: nil)
      @security_collector.record(type: :rate_limit_hit, severity: :low, message: "Rate limit triggered", ip: ip, url: url, method: method, meta: { limit: limit })
    end
    def record_cors_violation(ip: nil, origin: nil, url: nil)
      @security_collector.record(type: :cors_violation, severity: :medium, message: "CORS policy blocked request from origin: #{origin || 'unknown'}", ip: ip, url: url)
    end
    def record_security_event(type:, severity:, message:, **data)
      @security_collector.record(type: type, severity: severity, message: message, **data)
    end
    def flush
      c = @config
      payload = { siteId: c.site_id, appName: c.app_name, appVersion: c.app_version, environment: c.environment,
                  tags: c.tags, timestamp: Time.now.utc.iso8601 }
      payload[:system] = Metrics.system if c.system_metrics
      http = @http_collector.flush if c.http_tracking; payload[:http] = http if http
      errors = @error_collector.flush if c.error_tracking; payload[:errors] = errors unless errors.nil? || errors.empty?
      security = @security_collector.flush if c.security_tracking; payload[:security] = security if security
      payload[:runtime] = Metrics.runtime if c.runtime_metrics; payload[:envSecurity] = Metrics.environment if c.env_security
      if c.dep_audit && Time.now - @last_audit >= c.dep_audit_interval.to_i; payload[:depAudit] = Metrics.dependencies; @last_audit = Time.now; end
      payload[:heartbeat] = true if c.heartbeat
      @reporter.send(payload)
    rescue StandardError
      false
    end
  end
end
