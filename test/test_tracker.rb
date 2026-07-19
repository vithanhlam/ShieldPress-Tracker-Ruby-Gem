require "minitest/autorun"
require_relative "../lib/shieldpress_tracker"

class TrackerTest < Minitest::Test
  def test_http_metrics
    collector = ShieldPressTracker::HttpCollector.new
    collector.record(path: "/x", method: "GET", status_code: 200, duration_ms: 10)
    collector.record(path: "/x", method: "GET", status_code: 500, duration_ms: 30)
    assert_equal 2, collector.flush[:totalRequests]
  end
  def test_security
    collector = ShieldPressTracker::SecurityCollector.new(100)
    collector.analyze(url: "/?x=<script>alert(1)</script>", ip: "127.0.0.1")
    assert_equal 1, collector.flush[:byType][:xss_attempt]
  end
  def test_config_accepts_auto
    tracker = ShieldPressTracker::Tracker.new(api_key: "key", site_id: "auto")
    assert_equal "auto", tracker.config.site_id
  end
  def test_error_capture_never_raises
    collector = ShieldPressTracker::ErrorCollector.new(10)
    collector.capture(StandardError.new("safe error"), request_id: "abc")
    assert_equal "StandardError", collector.flush.first[:type]
  end
  def test_ignored_path_is_not_collected
    tracker = ShieldPressTracker::Tracker.new(api_key: "key", site_id: "auto")
    tracker.record_request(path: "/health", status_code: 200, duration_ms: 1)
    assert_nil tracker.http_collector.flush
  end
  def test_credentials_are_redacted
    reporter = ShieldPressTracker::Reporter.new("https://example.test", "key")
    clean = reporter.redact(authorization: "Bearer abc", meta: { password: "secret", url: "/?token=abc&x=1" })
    assert_equal "[REDACTED]", clean[:authorization]
    assert_equal "[REDACTED]", clean[:meta][:password]
    refute_includes clean[:meta][:url], "abc"
  end
  def test_network_failure_does_not_raise
    reporter = ShieldPressTracker::Reporter.new("http://127.0.0.1:1", "key")
    refute reporter.send(siteId: "auto")
  end
end
