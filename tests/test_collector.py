import base64
from datetime import datetime, timedelta, timezone
import unittest

import collector


class CollectorTests(unittest.TestCase):
    def test_decode_feed_plain_and_base64(self) -> None:
        sample = "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#Test"
        self.assertEqual(collector.decode_feed(sample), sample)

        b64 = base64.b64encode(sample.encode("utf-8")).decode("ascii")
        self.assertEqual(collector.decode_feed(b64), sample)

        urlsafe = base64.urlsafe_b64encode(sample.encode("utf-8")).decode("ascii").rstrip("=")
        self.assertEqual(collector.decode_feed(urlsafe), sample)

    def test_canonical_normalizes_mixed_case_scheme(self) -> None:
        uri = "  VlEsS://11111111-1111-1111-1111-111111111111@example.com:443#Node  "
        self.assertEqual(
            collector.canonical(uri),
            "vless://11111111-1111-1111-1111-111111111111@example.com:443#Node",
        )

    def test_valid_vless_filters_invalid_and_private_hosts(self) -> None:
        self.assertTrue(
            collector.valid_vless("vless://uuid-123@1.1.1.1:443?security=reality#OK")
        )
        self.assertTrue(
            collector.valid_vless("vless://uuid-123@vpn.example.com:8443?security=tls#OK")
        )
        self.assertFalse(collector.valid_vless("vless://uuid-123@127.0.0.1:443#Loopback"))
        self.assertFalse(collector.valid_vless("vless://uuid-123@192.168.1.1:443#Private"))
        self.assertFalse(collector.valid_vless("vless://uuid-123@localhost:443#Localhost"))
        self.assertFalse(collector.valid_vless("vless://@example.com:443#NoUser"))
        self.assertFalse(collector.valid_vless("vless://uuid-123@example.com#NoPort"))
        self.assertFalse(collector.valid_vless("vmess://uuid-123@example.com:443#WrongScheme"))

    def test_deduplicate_ignores_remark_and_query_order(self) -> None:
        links = [
            "vless://uuid-1@Example.COM:443?security=tls&type=ws#LabelOne",
            "vless://uuid-1@example.com:443?type=ws&security=tls#LabelTwo",
            "vless://uuid-2@example.com:443?type=ws&security=tls#OtherUser",
        ]
        deduped = collector.deduplicate(links)
        self.assertEqual(len(deduped), 2)
        self.assertEqual(deduped[0], links[0])
        self.assertEqual(deduped[1], links[2])

    def test_extract_links_trims_punctuation(self) -> None:
        text = "Here is (vless://uuid-1@example.com:443?security=tls#A), and 'vless://uuid-2@example.org:8443#B';"
        links = collector.extract_links(text)
        self.assertEqual(
            links,
            [
                "vless://uuid-1@example.com:443?security=tls#A",
                "vless://uuid-2@example.org:8443#B",
            ],
        )

    def test_vless_to_xray_outbound_reality_and_tls_ws(self) -> None:
        reality_uri = (
            "vless://11111111-1111-1111-1111-111111111111@203.0.113.10:443"
            "?security=reality&type=tcp&flow=xtls-rprx-vision&pbk=TESTKEY&sid=abcd&sni=www.google.com&fp=chrome#R"
        )
        out = collector.vless_to_xray_outbound(reality_uri, "n1")
        self.assertIsNotNone(out)
        assert out is not None
        self.assertEqual(out["streamSettings"]["security"], "reality")
        self.assertEqual(out["streamSettings"]["realitySettings"]["publicKey"], "TESTKEY")
        self.assertEqual(out["settings"]["flow"], "xtls-rprx-vision")
        self.assertEqual(out["settings"]["address"], "203.0.113.10")
        self.assertEqual(out["settings"]["port"], 443)

        # Missing pbk for reality should be rejected
        bad_reality = "vless://11111111-1111-1111-1111-111111111111@203.0.113.10:443?security=reality#Bad"
        self.assertIsNone(collector.vless_to_xray_outbound(bad_reality, "bad"))

        ws_uri = "vless://uuid-2@example.com:443?security=tls&type=ws&path=/vless&host=cdn.example.com&sni=cdn.example.com#W"
        ws_out = collector.vless_to_xray_outbound(ws_uri, "n2")
        self.assertIsNotNone(ws_out)
        assert ws_out is not None
        self.assertEqual(ws_out["streamSettings"]["network"], "ws")
        self.assertEqual(ws_out["streamSettings"]["wsSettings"]["path"], "/vless")

    def test_free_worker_filter_and_host_diversity(self) -> None:
        self.assertTrue(
            collector.is_free_worker_node("vless://u@104.18.1.1:443?security=tls&type=ws&sni=abc.workers.dev#W")
        )
        self.assertFalse(
            collector.is_free_worker_node("vless://u@203.0.113.5:443?security=reality&pbk=ABC&sni=yahoo.com#R")
        )

        ranked = [
            (0, 10.0, "vless://u1@1.1.1.1:443#A", {}),
            (0, 11.0, "vless://u2@1.1.1.1:8443#B", {}),
            (0, 20.0, "vless://u3@2.2.2.2:443#C", {}),
        ]
        selected = collector.select_diverse_top(ranked, max_nodes=2, max_per_host=1)
        self.assertEqual([x[2] for x in selected], [ranked[0][2], ranked[2][2]])

    def test_stability_score_prefers_zero_drop_low_jitter_and_high_uptime(self) -> None:
        stable = collector.stability_score(
            [22.0, 24.0, 23.0],
            rounds=3,
            hist={"seen_runs": 5, "ok_runs": 5, "streak": 5},
            security="reality",
        )
        spiky = collector.stability_score(
            [15.0, 18.0, 260.0],
            rounds=3,
            hist={"seen_runs": 5, "ok_runs": 5, "streak": 5},
            security="reality",
        )
        flaky_history = collector.stability_score(
            [22.0, 24.0, 23.0],
            rounds=3,
            hist={"seen_runs": 6, "ok_runs": 3, "streak": 1},
            security="reality",
        )
        dropped_now = collector.stability_score(
            [10.0, 11.0],
            rounds=3,
            hist={"seen_runs": 5, "ok_runs": 5, "streak": 5},
            security="reality",
        )

        self.assertEqual(stable[0], 0)
        self.assertEqual(dropped_now[0], 1)
        self.assertLess((stable[0], stable[1]), (dropped_now[0], dropped_now[1]))
        self.assertLess(stable[1], spiky[1])
        self.assertLess(stable[1], flaky_history[1])

    def test_update_history_tracks_streaks_and_prunes_old_entries(self) -> None:
        now = datetime(2026, 12, 30, 0, 0, 0, tzinfo=timezone.utc)
        old_time = (now - timedelta(days=10)).isoformat(timespec="seconds")
        uri_ok = "vless://uuid-1@example.com:443?security=tls#OK"
        uri_fail = "vless://uuid-2@example.org:443?security=tls#FAIL"

        initial = {
            "stale_node_hash": {
                "seen_runs": 3,
                "ok_runs": 3,
                "streak": 3,
                "ema_ms": 20.0,
                "last_seen_utc": old_time,
            },
            collector.node_hash(uri_ok): {
                "seen_runs": 2,
                "ok_runs": 2,
                "streak": 2,
                "ema_ms": 30.0,
                "last_seen_utc": now.isoformat(timespec="seconds"),
            },
            collector.node_hash(uri_fail): {
                "seen_runs": 2,
                "ok_runs": 2,
                "streak": 2,
                "ema_ms": 30.0,
                "last_seen_utc": now.isoformat(timespec="seconds"),
            },
        }
        updated = collector.update_history(
            initial,
            {uri_ok: [20.0, 22.0, 21.0], uri_fail: [20.0]},
            rounds=3,
            now_dt=now,
        )
        self.assertNotIn("stale_node_hash", updated)
        self.assertEqual(updated[collector.node_hash(uri_ok)]["streak"], 3)
        self.assertEqual(updated[collector.node_hash(uri_ok)]["ok_runs"], 3)
        self.assertEqual(updated[collector.node_hash(uri_fail)]["streak"], 0)
        self.assertEqual(updated[collector.node_hash(uri_fail)]["seen_runs"], 3)


if __name__ == "__main__":
    unittest.main()
