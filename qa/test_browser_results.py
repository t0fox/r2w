"""Автономные проверки критериев Chrome и окна диагностики. Windows не нужна."""
import unittest

from browser_results import cold_start, controls, evaluate, markdown, matrix, probe_counters, probe_report, probe_window


PAGE = dict(domain="discord.com", http=200, text_length=230, internal_links=2, loaded_images=5,
            challenge=False, login_prompt=True)


def snapshot(pending=0, probe="", epoch="1", **changes):
    keys = ("raw_started raw_sent raw_syn_ack raw_ack raw_tls raw_verified h3_started h3_completed "
            "h3_requests h3_responses h3_series h3_budget_passed h3_bytes h3_partial_bytes "
            "h3_series_bytes h3_ok h3_http_error h3_unknown h3_dns h3_limit h3_local h3_progress "
            "h3_failed h3_timeout synthesized syn_started")
    stats = dict.fromkeys(keys.split(), 0)
    stats.update(pending_checks=pending, h3_first_status=None, **changes)
    return dict(enabled=True, probe=probe, stats=stats, network_epoch=epoch)


class BrowserResults(unittest.TestCase):
    def test_one_reset_before_capture_and_no_retry_on_background_traffic(self):
        calls = []
        def read(cmd):
            calls.append(cmd)
            enabled = cmd == "--enable"
            return dict(running=True, desired=enabled, enabled=enabled, error="",
                        catalog=[] if cmd == "--clear" else [{}], boxes=[], experience=[])
        self.assertEqual(cold_start(read)["catalog"], [])
        self.assertEqual(calls, ["--disable", "--clear", "--enable"])

    def test_uncleared_state_or_failed_command_stops_before_chrome(self):
        for key in ["catalog", "boxes", "experience", "prior_plans", "domain_state",
                    "error", "enabled", "desired", "running"]:
            calls = []
            def read(cmd):
                calls.append(cmd)
                data = dict(running=True, enabled=False, desired=False, error="",
                            catalog=[], boxes=[], experience=[])
                if cmd == "--clear":
                    data[key] = False if key == "running" else True if key in ("enabled", "desired") else [1]
                return data
            with self.assertRaises(RuntimeError, msg=key):
                cold_start(read)
            self.assertEqual(calls, ["--disable", "--clear"])

    def test_two_of_three_and_controls_are_separate(self):
        challenge = dict(PAGE, challenge=True)
        report = matrix([[PAGE], [challenge], [PAGE]], ["discord.com"])
        entry = report["sites"]["discord.com"]
        self.assertEqual((entry["successes"], entry["accepted"]), (2, True))
        report["controls"] = controls([dict(challenge, enabled=mode) for mode in (False, True)],
                                      ["discord.com"])
        report["network_measurement"] = "deadline"
        self.assertIn("2/3 | да | challenge × 1 | challenge | challenge", markdown(report))
        self.assertFalse(matrix([[challenge], [challenge], [PAGE]], ["discord.com"])
                         ["sites"]["discord.com"]["accepted"])

    def test_invalid_inputs(self):
        for batches in ([[PAGE], [PAGE]], [[PAGE], [PAGE, PAGE], [PAGE]], [[PAGE], [], [PAGE]]):
            with self.assertRaises(ValueError):
                matrix(batches, ["discord.com"])
        with self.assertRaises(ValueError):
            controls([dict(PAGE, enabled=True)] * 2, ["discord.com"])
        with self.assertRaises(ValueError):
            evaluate(dict(PAGE, http=700))

    def test_http_and_observed_content(self):
        for fields, reason in [
            ({}, "ok"), (dict(http=401), "auth"), (dict(http=503), "http_503"),
            (dict(documents=[["discord.com", 200], ["discord.com", 403]]), "http_403"),
            (dict(loaded_images=0), "login_prompt"),
            (dict(login_prompt=False, internal_links=0), "page_unconfirmed"),
            (dict(http=None, error="net::ERR_NAME_NOT_RESOLVED"), "dns_error"),
            (dict(error="Page.goto: Timeout 25000ms exceeded."), "timeout"),
            (dict(final_host="discord.com.test"), "other_host"),
            (dict(error="Browser closed"), "browser_error"),
        ]:
            with self.subTest(fields=fields):
                self.assertEqual(evaluate(dict(PAGE, **fields))["result"], reason)
        error = evaluate(dict(PAGE, http=None, documents=[["discord.com", 301], ["discord.com", 403]],
                              error="net::ERR_HTTP_RESPONSE_CODE_FAILURE"))
        self.assertEqual(error["result"], "http_403")
        self.assertTrue(error["browser_error"])

    def test_youtube_requires_both_segments(self):
        part = dict(progress_s=5.1, decoded_frames=82, height=720)
        played = dict(part, domain="youtube.com", http=200, playback=True, initial_playback=True,
                      seek_s=300, seek=part)
        self.assertEqual(evaluate(played)["result"], "ok")
        for fields in (dict(seek="Нет участка вне буфера"), dict(seek=dict(part, decoded_frames=0)),
                       dict(progress_s=1), dict(playback=False), dict(challenge=True)):
            self.assertNotEqual(evaluate(dict(played, **fields))["result"], "ok")

    def window(self, *states):
        now = 0.
        commands = []

        def read(cmd):
            state = states[min(len(commands), len(states) - 1)]
            commands.append(cmd)
            return state

        def sleep(s):
            nonlocal now
            now += s

        return commands, probe_report(*probe_window(read, lambda: now, sleep, timeout=1))

    def test_baseline_after_background_and_control(self):
        commands, report = self.window(snapshot(1), snapshot(syn_started=7),
                                       snapshot(1, "Проверка…"), snapshot(1, "RAW"),
                                       snapshot(0, "RAW", syn_started=8))
        self.assertEqual(commands[:3], ["--status", "--status", "--probe"])
        self.assertTrue(report["complete"])
        self.assertEqual(report["counters"]["syn_started"], 8)
        self.assertEqual(report["window_including_background"]["syn_started"], 1)
        self.assertNotIn("h3_first_status", report["window_including_background"])

    def test_incomplete_measurement_cannot_report_success(self):
        for states, reason in [
            ([snapshot(1, "RAW")], "queue_busy"),
            ([snapshot(), snapshot(1, "RAW")], "deadline"),
            ([snapshot(), snapshot(0, "Проверка…")], "deadline"),
            ([snapshot(), snapshot(0, "RAW", epoch="2")], "network_changed"),
        ]:
            commands, report = self.window(*states)
            self.assertEqual(report["measurement"], reason)
            self.assertEqual("--probe" in commands, reason != "queue_busy")
            self.assertFalse(report["complete"])
            self.assertIsNone(report["result"])
            self.assertIsNone(report["window_including_background"])

    def test_complete_series_counts_all_responses(self):
        stats = snapshot(h3_started=1, h3_completed=1, h3_ok=1, h3_requests=12, h3_responses=12,
                         h3_series=1, h3_series_bytes=3012, h3_bytes=3012)["stats"]
        probe_counters(stats)
        with self.assertRaises(AssertionError):
            probe_counters(dict(stats, h3_bytes=251))
        with self.assertRaises(ValueError):
            probe_counters(dict(stats, h3_first_status=0))
        probe_counters(dict(stats, h3_ok=0, h3_completed=0, h3_timeout=1,
                            h3_responses=11, h3_bytes=2761))


if __name__ == "__main__":
    unittest.main()
