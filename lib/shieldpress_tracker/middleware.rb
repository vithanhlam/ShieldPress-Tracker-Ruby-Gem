module ShieldPressTracker
  class Middleware
    def initialize(app, tracker = nil); @app, @tracker = app, tracker || ShieldPress.instance end
    def call(env)
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC); path = env["PATH_INFO"] || "/"; method = env["REQUEST_METHOD"] || "GET"
      headers = env.select { |k, _| k.start_with?("HTTP_") }.to_h { |k, v| [k.delete_prefix("HTTP_").tr("_", "-").downcase, v] }
      @tracker.analyze_request(url: path, method: method, headers: headers, ip: env["REMOTE_ADDR"], query: env["QUERY_STRING"])
      status, response_headers, body = @app.call(env)
      [status, response_headers, body]
    rescue StandardError => e
      @tracker.capture_error(e, url: path, method: method); raise
    ensure
      if started
        duration = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000
        @tracker.record_request(path: path, method: method, status_code: status || 500, duration_ms: duration)
      end
    end
  end
end

