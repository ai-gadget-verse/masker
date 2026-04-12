"""masker のユニットテスト"""

import os
import sys
import tempfile

import pytest

# src ディレクトリをインポートパスに追加する
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from masker import (
    PATTERNS,
    VERSION,
    build_active_patterns,
    mask_text,
)

MASK_CHAR = "***"


# ──────────────────────────────────────────────
# P01: メールアドレス
# ──────────────────────────────────────────────

class TestP01Email:
    def test_basic(self):
        text = "連絡先: user@example.com"
        result, counts = mask_text(text, PATTERNS, MASK_CHAR)
        assert "user@example.com" not in result
        assert MASK_CHAR in result
        assert counts.get("P01") == 1

    def test_subdomain(self):
        text = "hanako.tanaka@company.co.jp"
        result, counts = mask_text(text, PATTERNS, MASK_CHAR)
        assert counts.get("P01") == 1

    def test_plus_address(self):
        text = "user+tag@mail.example.com"
        result, counts = mask_text(text, PATTERNS, MASK_CHAR)
        assert counts.get("P01") == 1

    def test_multiple_emails(self):
        text = "from: a@x.com to: b@y.com"
        _, counts = mask_text(text, PATTERNS, MASK_CHAR)
        assert counts.get("P01") == 2

    def test_no_false_positive_at_only(self):
        """@だけでは検知しない"""
        text = "名前@会社"
        _, counts = mask_text(text, PATTERNS, MASK_CHAR)
        assert counts.get("P01", 0) == 0


# ──────────────────────────────────────────────
# P02: 電話番号
# ──────────────────────────────────────────────

class TestP02Phone:
    def test_tokyo(self):
        text = "TEL: 03-1234-5678"
        result, counts = mask_text(text, PATTERNS, MASK_CHAR)
        assert "03-1234-5678" not in result
        assert counts.get("P02") == 1

    def test_mobile(self):
        text = "携帯: 090-9876-5432"
        _, counts = mask_text(text, PATTERNS, MASK_CHAR)
        assert counts.get("P02") == 1

    def test_osaka(self):
        text = "06-9999-0000"
        _, counts = mask_text(text, PATTERNS, MASK_CHAR)
        assert counts.get("P02") == 1

    def test_rural_3_3_4(self):
        text = "0123-45-6789"
        _, counts = mask_text(text, PATTERNS, MASK_CHAR)
        assert counts.get("P02") == 1

    def test_space_separator(self):
        text = "090 1234 5678"
        _, counts = mask_text(text, PATTERNS, MASK_CHAR)
        assert counts.get("P02") == 1

    def test_multiple_phones(self):
        text = "03-1234-5678 または 090-0000-1111"
        _, counts = mask_text(text, PATTERNS, MASK_CHAR)
        assert counts.get("P02") == 2


# ──────────────────────────────────────────────
# P03: 郵便番号
# ──────────────────────────────────────────────

class TestP03PostalCode:
    def test_with_mark(self):
        text = "住所: 〒100-0001 東京都"
        result, counts = mask_text(text, PATTERNS, MASK_CHAR)
        assert "〒100-0001" not in result
        assert counts.get("P03") == 1

    def test_without_mark(self):
        text = "郵便番号: 100-0001"
        _, counts = mask_text(text, PATTERNS, MASK_CHAR)
        assert counts.get("P03") == 1

    def test_no_false_positive_date(self):
        """日付形式 (YYYY-MM) は検知しない"""
        text = "日付: 2026-04"
        _, counts = mask_text(text, PATTERNS, MASK_CHAR)
        # 4桁-2桁は郵便番号のパターン (3桁-4桁) と異なるため誤検知なし
        assert counts.get("P03", 0) == 0


# ──────────────────────────────────────────────
# P04: クレジットカード番号
# ──────────────────────────────────────────────

class TestP04CreditCard:
    def test_hyphen_separator(self):
        text = "カード: 1234-5678-9012-3456"
        result, counts = mask_text(text, PATTERNS, MASK_CHAR)
        assert "1234-5678-9012-3456" not in result
        assert counts.get("P04") == 1

    def test_space_separator(self):
        text = "9999 8888 7777 6666"
        _, counts = mask_text(text, PATTERNS, MASK_CHAR)
        assert counts.get("P04") == 1

    def test_not_matched_as_mynumber(self):
        """16桁カード番号がマイナンバー(12桁)として誤検知されない"""
        text = "1234-5678-9012-3456"
        result, counts = mask_text(text, PATTERNS, MASK_CHAR)
        # P04で1件、P05での誤検知はない
        assert counts.get("P04") == 1
        assert result.count(MASK_CHAR) == 1


# ──────────────────────────────────────────────
# P05: マイナンバー
# ──────────────────────────────────────────────

class TestP05MyNumber:
    def test_space_separator(self):
        text = "マイナンバー: 1234 5678 9012"
        result, counts = mask_text(text, PATTERNS, MASK_CHAR)
        assert "1234 5678 9012" not in result
        assert counts.get("P05") == 1

    def test_hyphen_separator(self):
        text = "個人番号: 1234-5678-9012"
        _, counts = mask_text(text, PATTERNS, MASK_CHAR)
        assert counts.get("P05") == 1


# ──────────────────────────────────────────────
# P06: IPアドレス（IPv4）
# ──────────────────────────────────────────────

class TestP06IPv4:
    def test_private_ip(self):
        text = "サーバー: 192.168.0.1"
        result, counts = mask_text(text, PATTERNS, MASK_CHAR)
        assert "192.168.0.1" not in result
        assert counts.get("P06") == 1

    def test_loopback(self):
        text = "ループバック: 127.0.0.1"
        _, counts = mask_text(text, PATTERNS, MASK_CHAR)
        assert counts.get("P06") == 1

    def test_public_ip(self):
        text = "203.0.113.42 からのアクセス"
        _, counts = mask_text(text, PATTERNS, MASK_CHAR)
        assert counts.get("P06") == 1

    def test_multiple_ips(self):
        text = "from 10.0.0.1 to 10.0.0.2"
        _, counts = mask_text(text, PATTERNS, MASK_CHAR)
        assert counts.get("P06") == 2

    def test_no_false_positive_version(self):
        """バージョン番号 1.2.3 は4オクテットでないため検知しない"""
        text = "version 1.2.3"
        _, counts = mask_text(text, PATTERNS, MASK_CHAR)
        assert counts.get("P06", 0) == 0


# ──────────────────────────────────────────────
# --only / --exclude オプション
# ──────────────────────────────────────────────

class TestPatternFilter:
    def test_only_p01(self):
        text = "mail@example.com 03-1234-5678"
        active = build_active_patterns("P01", None)
        _, counts = mask_text(text, active, MASK_CHAR)
        assert counts.get("P01") == 1
        assert counts.get("P02", 0) == 0

    def test_only_p02(self):
        text = "mail@example.com 03-1234-5678"
        active = build_active_patterns("P02", None)
        _, counts = mask_text(text, active, MASK_CHAR)
        assert counts.get("P02") == 1
        assert counts.get("P01", 0) == 0

    def test_exclude_p01(self):
        text = "mail@example.com 03-1234-5678"
        active = build_active_patterns(None, "P01")
        _, counts = mask_text(text, active, MASK_CHAR)
        assert counts.get("P01", 0) == 0
        assert counts.get("P02") == 1

    def test_only_multiple(self):
        text = "mail@example.com 03-1234-5678 192.168.0.1"
        active = build_active_patterns("P01,P06", None)
        _, counts = mask_text(text, active, MASK_CHAR)
        assert counts.get("P01") == 1
        assert counts.get("P06") == 1
        assert counts.get("P02", 0) == 0

    def test_only_and_exclude_combined(self):
        """--only P01,P02 --exclude P02 の場合 P01 のみ有効"""
        text = "mail@example.com 03-1234-5678"
        active = build_active_patterns("P01,P02", "P02")
        _, counts = mask_text(text, active, MASK_CHAR)
        assert counts.get("P01") == 1
        assert counts.get("P02", 0) == 0

    def test_invalid_pattern_id_only(self):
        """不正なパターンIDで sys.exit(3) が呼ばれる"""
        with pytest.raises(SystemExit) as exc_info:
            build_active_patterns("P99", None)
        assert exc_info.value.code == 3

    def test_invalid_pattern_id_exclude(self):
        with pytest.raises(SystemExit) as exc_info:
            build_active_patterns(None, "ZZZ")
        assert exc_info.value.code == 3


# ──────────────────────────────────────────────
# カスタムマスキング文字
# ──────────────────────────────────────────────

class TestCustomMaskChar:
    def test_redacted(self):
        text = "user@example.com"
        result, _ = mask_text(text, PATTERNS, "[REDACTED]")
        assert "[REDACTED]" in result
        assert "user@example.com" not in result

    def test_empty_string(self):
        text = "user@example.com"
        result, counts = mask_text(text, PATTERNS, "")
        assert counts.get("P01") == 1
        # 空文字列でマスキングされるため元テキストは存在しない
        assert "user@example.com" not in result


# ──────────────────────────────────────────────
# ファイル入出力（read_input / write_output）
# ──────────────────────────────────────────────

class TestFileIO:
    def test_read_input_file(self):
        """一時ファイルから読み込めること"""
        from masker import read_input

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".txt", encoding="utf-8", delete=False
        ) as f:
            f.write("user@example.com")
            tmp_path = f.name

        try:
            text = read_input(tmp_path)
            assert text == "user@example.com"
        finally:
            os.unlink(tmp_path)

    def test_read_input_file_not_found(self):
        """存在しないファイルで sys.exit(1) が呼ばれる"""
        from masker import read_input

        with pytest.raises(SystemExit) as exc_info:
            read_input("/nonexistent/path/file.txt")
        assert exc_info.value.code == 1

    def test_read_input_unsupported_extension(self):
        """非対応拡張子で sys.exit(1) が呼ばれる"""
        from masker import read_input

        with pytest.raises(SystemExit) as exc_info:
            read_input("document.json")
        assert exc_info.value.code == 1

    def test_write_output_file(self):
        """一時ファイルに書き出せること"""
        from masker import write_output

        with tempfile.NamedTemporaryFile(
            suffix=".txt", delete=False
        ) as f:
            tmp_path = f.name

        try:
            dest = write_output("masked content", tmp_path)
            assert dest == tmp_path
            with open(tmp_path, encoding="utf-8") as f:
                assert f.read() == "masked content"
        finally:
            os.unlink(tmp_path)

    def test_write_output_stdout(self, capsys):
        """出力先省略時は stdout に書き出し、戻り値が 'stdout' であること"""
        from masker import write_output

        dest = write_output("hello", None)
        assert dest == "stdout"
        captured = capsys.readouterr()
        assert captured.out == "hello"


# ──────────────────────────────────────────────
# バージョン
# ──────────────────────────────────────────────

class TestVersion:
    def test_version_string(self):
        assert VERSION == "0.1.0"


# ──────────────────────────────────────────────
# サンプルファイルを使った結合テスト
# ──────────────────────────────────────────────

class TestIntegration:
    SAMPLE_PATH = os.path.join(
        os.path.dirname(__file__), "..", "testdata", "sample.txt"
    )

    def test_sample_file_masks_all_patterns(self):
        """sample.txt を処理して全パターンが検知されること"""
        from masker import read_input

        text = read_input(self.SAMPLE_PATH)
        result, counts = mask_text(text, PATTERNS, MASK_CHAR)

        # sample.txt には各パターンが含まれているため、すべて検出される
        assert counts.get("P01", 0) >= 1, "P01(メール)が検出されていない"
        assert counts.get("P02", 0) >= 1, "P02(電話)が検出されていない"
        assert counts.get("P03", 0) >= 1, "P03(郵便番号)が検出されていない"
        assert counts.get("P04", 0) >= 1, "P04(クレカ)が検出されていない"
        assert counts.get("P05", 0) >= 1, "P05(マイナンバー)が検出されていない"
        assert counts.get("P06", 0) >= 1, "P06(IP)が検出されていない"

    def test_sample_file_no_residual_pii(self):
        """マスキング後に代表的な個人情報が残っていないこと"""
        from masker import read_input

        text = read_input(self.SAMPLE_PATH)
        result, _ = mask_text(text, PATTERNS, MASK_CHAR)

        assert "yamada.taro@example.com" not in result
        assert "03-1234-5678" not in result
        assert "〒100-0001" not in result
        assert "1234-5678-9012-3456" not in result
        assert "1234 5678 9012" not in result
        assert "192.168.0.1" not in result
