require "etc"
require "json"
require "rbconfig"
require "socket"
require "time"

module ShieldPressTracker
  module Helpers
    def self.percentile(values, percentile)
      return 0 if values.empty?
      values.sort[[(percentile / 100.0 * values.length).ceil - 1, 0].max]
    end
  end

  class HttpCollector
    def initialize
      @records, @started, @mutex = [], Process.clock_gettime(Process::CLOCK_MONOTONIC), Mutex.new
    end
    def record(path:, method:, status_code:, duration_ms:)
      @mutex.synchronize { @records.shift(1000) if @records.length >= 10_000; @records << [path, method, status_code.to_i, duration_ms.to_f] }
    rescue StandardError
      nil
    end
    def flush
      records = @mutex.synchronize { rows = @records; @records = []; rows }
      return nil if records.empty?
      now = Process.clock_gettime(Process::CLOCK_MONOTONIC); elapsed = [now - @started, 0.001].max; @started = now
      durations, statuses, grouped = records.map(&:last), Hash.new(0), Hash.new { |h, k| h[k] = [] }
      records.each { |path, method, status, ms| statuses[status.to_s] += 1; grouped[[method, path]] << [status, ms] }
      top = grouped.map do |(method, path), rows|
        times = rows.map(&:last)
        { path: path, method: method, count: rows.length, avgMs: (times.sum / times.length).round,
          p95Ms: Helpers.percentile(times, 95), errorCount: rows.count { |r| r[0] >= 400 } }
      end.sort_by { |x| -x[:count] }.first(20)
      { totalRequests: records.length, totalErrors: records.count { |r| r[2] >= 500 }, avgResponseMs: (durations.sum / durations.length).round,
        p50ResponseMs: Helpers.percentile(durations, 50), p95ResponseMs: Helpers.percentile(durations, 95),
        p99ResponseMs: Helpers.percentile(durations, 99), maxResponseMs: durations.max, statusCodes: statuses,
        topPaths: top, requestsPerSecond: (records.length / elapsed).round(2) }
    rescue StandardError
      nil
    end
  end

  class ErrorCollector
    def initialize(maximum); @maximum, @events, @mutex = maximum, [], Mutex.new end
    def capture(error, meta = {})
      event = { message: error.to_s[0, 4096], type: error.class.name, timestamp: Time.now.utc.iso8601 }
      event[:stack] = Array(error.backtrace).join("\n")[0, 4096] if error.respond_to?(:backtrace)
      meta = meta.dup
      { url: :url, method: :method, status_code: :statusCode }.each { |from, to| event[to] = meta.delete(from) if meta.key?(from) }
      event[:meta] = meta unless meta.empty?
      @mutex.synchronize { @events << event; @events = @events.last(@maximum) }
    rescue StandardError
      nil
    end
    def flush; @mutex.synchronize { rows = @events; @events = []; rows } end
  end

  class SecurityCollector
    RULES = [
      [:sql_injection, :critical, /\b(union|select|drop|delete)\b.*\b(from|table|where)\b|--|\/\*/i],
      [:xss_attempt, :high, /<script|javascript:|onerror\s*=/i],
      [:command_injection, :critical, /[;&|`]\s*(rm|curl|wget|bash|sh|python)\b|\$\(/i],
      [:suspicious_path, :high, /\.\.\/|%2e%2e|\/\.env|\/\.git/i],
      [:bot_detected, :medium, /sqlmap|nikto|nmap|burp|nuclei|wpscan/i]
    ].freeze
    def initialize(maximum); @maximum, @events, @ips, @mutex = maximum, [], {}, Mutex.new end
    def record(type:, severity:, message:, **data)
      event = { type: type, severity: severity, message: message.to_s[0, 4096], timestamp: Time.now.utc.iso8601 }.merge(data.compact)
      @mutex.synchronize do
        @events << event; @events = @events.last(@maximum)
        if data[:ip]; row = (@ips[data[:ip]] ||= { count: 0, types: [] }); row[:count] += 1; row[:types] |= [type]; end
      end
    end
    def analyze(url:, method: "GET", headers: {}, body: nil, ip: nil, query: nil)
      headers = headers.transform_keys { |k| k.to_s.downcase }; text = "#{url} #{body} #{query.to_json}"; ua = headers["user-agent"].to_s
      RULES.each do |type, severity, pattern|
        target = type == :bot_detected ? ua : text
        record(type: type, severity: severity, message: "#{type.to_s.tr('_', ' ')} detected in request", ip: ip, url: url,
               method: method, userAgent: ua, payload: %i[sql_injection xss_attempt command_injection].include?(type) ? text[0, 500] : nil) if pattern.match?(target)
      end
      record(type: :oversized_payload, severity: :medium, message: "Request payload exceeds 10MB", ip: ip, url: url, method: method) if headers["content-length"].to_i > 10 * 1024 * 1024
    rescue StandardError
      nil
    end
    def flush
      events = @mutex.synchronize { rows = @events; @events = []; rows }
      return nil if events.empty? && @ips.empty?
      severity = %i[critical high medium low info].to_h { |x| [x, 0] }; types = Hash.new(0)
      events.each { |e| severity[e[:severity]] += 1; types[e[:type]] += 1 }
      ips = @ips.map { |ip, row| { ip: ip, count: row[:count], types: row[:types] } }.sort_by { |x| -x[:count] }.first(10)
      { totalEvents: events.length, bySeverity: severity, byType: types, topOffendingIps: ips, events: events.last(50) }
    rescue StandardError
      nil
    end
  end

  module Metrics
    def self.system
      { cpuPercent: 0, cpuCount: Etc.nprocessors, memUsedMb: 0, memTotalMb: 0, memPercent: 0,
        uptimeSeconds: Process.clock_gettime(Process::CLOCK_MONOTONIC).round, loadAvg: [0, 0, 0], platform: RUBY_PLATFORM,
        rubyVersion: RUBY_VERSION, pid: Process.pid, osName: RbConfig::CONFIG["host_os"], osArch: RbConfig::CONFIG["host_cpu"],
        hostname: Socket.gethostname, cwd: Dir.pwd, execPath: RbConfig.ruby }
    end
    def self.runtime
      { threadCount: Thread.list.length, gcCount: GC.stat[:count], heapLiveSlots: GC.stat[:heap_live_slots], rubyEngine: defined?(RUBY_ENGINE) ? RUBY_ENGINE : "ruby" }
    end
    def self.environment
      names = ENV.keys.select { |k| k.match?(/KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL/i) }.first(50)
      { rubyVersion: RUBY_VERSION, rubyPlatform: RUBY_PLATFORM, debugModeEnabled: !!$DEBUG,
        envVarWarnings: names.map { |k| "Potential secret present in environment variable: #{k}" }, securityHeaders: [], opensslVersion: defined?(OpenSSL) ? OpenSSL::OPENSSL_VERSION : nil }
    end
    def self.dependencies
      specs = Gem.loaded_specs.values
      { totalDeps: specs.length, totalVulnerabilities: 0, bySeverity: {}, vulnerabilities: [], outdatedCount: 0,
        lastAuditAt: Time.now.utc.iso8601, packages: specs.first(200).map { |s| { name: s.name, version: s.version.to_s } } }
    end
  end
end

