from __future__ import annotations

import unittest

from hb_agent.cli import CliError, parse_cli


class CliTests(unittest.TestCase):
    def test_exact_six_arguments(self) -> None:
        args = parse_cli(
            [
                "--baseurl",
                "https://gateway.example/v1/",
                "--key",
                "hb-test-key-123",
                "prompt",
                "请处理 - 这个 任务\n第二行",
            ]
        )
        self.assertEqual(args.baseurl, "https://gateway.example/v1")
        self.assertEqual(args.key, "hb-test-key-123")
        self.assertEqual(args.prompt, "请处理 - 这个 任务\n第二行")

    def test_wrong_count(self) -> None:
        with self.assertRaises(CliError):
            parse_cli(["--baseurl", "http://x", "--key", "k", "prompt"])
        with self.assertRaises(CliError):
            parse_cli(
                ["--baseurl", "http://x", "--key", "k", "prompt", "p", "extra"]
            )

    def test_fixed_names_and_order(self) -> None:
        base = ["http://x", "k", "p"]
        with self.assertRaises(CliError):
            parse_cli(["--base-url", base[0], "--key", base[1], "prompt", base[2]])
        with self.assertRaises(CliError):
            parse_cli(["--baseurl", base[0], "--api-key", base[1], "prompt", base[2]])
        with self.assertRaises(CliError):
            parse_cli(["--baseurl", base[0], "--key", base[1], "ask", base[2]])

    def test_url_validation(self) -> None:
        with self.assertRaises(CliError):
            parse_cli(["--baseurl", "ftp://x", "--key", "k", "prompt", "p"])
        with self.assertRaises(CliError):
            parse_cli(["--baseurl", "http://x?q=1", "--key", "k", "prompt", "p"])
        with self.assertRaises(CliError):
            parse_cli(["--baseurl", "http://x#frag", "--key", "k", "prompt", "p"])

    def test_empty_values(self) -> None:
        with self.assertRaises(CliError):
            parse_cli(["--baseurl", "http://x", "--key", " ", "prompt", "p"])
        with self.assertRaises(CliError):
            parse_cli(["--baseurl", "http://x", "--key", "k", "prompt", " \n "])


if __name__ == "__main__":
    unittest.main()
