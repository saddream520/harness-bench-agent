from __future__ import annotations

import unittest

from hb_agent.timeutil import (
    extract_wayback_timestamp,
    wayback_timestamp_date,
)


class WaybackTimeTests(unittest.TestCase):
    def test_extract_wayback_timestamp(self) -> None:
        self.assertEqual(
            extract_wayback_timestamp(
                "https://web.archive.org/web/20240630120000id_/"
                "https://example.com/article"
            ),
            "20240630120000",
        )
        self.assertEqual(
            extract_wayback_timestamp(
                "https://web.archive.org/web/20240630120000/"
                "https://example.com/article"
            ),
            "20240630120000",
        )
        self.assertEqual(
            extract_wayback_timestamp("https://example.com/article"),
            "",
        )
        self.assertEqual(extract_wayback_timestamp(None), "")

    def test_wayback_timestamp_date(self) -> None:
        self.assertEqual(
            wayback_timestamp_date("20240630120000"),
            "2024-06-30",
        )
        self.assertEqual(wayback_timestamp_date("2024-06-30"), "2024-06-30")
        self.assertEqual(wayback_timestamp_date("bad"), "")
        self.assertEqual(wayback_timestamp_date("20241399999999"), "")


if __name__ == "__main__":
    unittest.main()
