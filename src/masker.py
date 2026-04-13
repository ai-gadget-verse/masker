#!/usr/bin/env python3
"""masker - テキストデータ内の個人情報・機密情報をマスキングするCLIツール"""

import argparse
import io
import os
import re
import sys
from collections import defaultdict

# PyInstaller exe環境でstdout/stderrがUTF-8になるよう強制設定
# 通常のPython実行（pytestを含む）には影響しない
if getattr(sys, "frozen", False):
    if hasattr(sys.stdout, "buffer"):
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "buffer"):
        sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

VERSION = "0.1.0"

# 対応ファイル拡張子
SUPPORTED_EXTENSIONS = {".txt", ".log", ".csv", ".md"}

# マスキング対象パターン定義
PATTERNS = {
    "P01": {
        "name": "メールアドレス",
        # RFC 5321準拠の一般的なメールアドレス形式
        "regex": re.compile(
            r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}",
            re.IGNORECASE,
        ),
    },
    "P02": {
        "name": "電話番号",
        # 日本の電話番号: ハイフンまたはスペース区切り (固定・携帯・フリーダイヤル等)
        # 例: 03-1234-5678 / 090-1234-5678 / 0120-123-456
        "regex": re.compile(
            r"0\d{1,4}[- ]\d{1,4}[- ]\d{3,4}",
        ),
    },
    "P03": {
        "name": "郵便番号",
        # 例: 〒100-0001 / 100-0001
        "regex": re.compile(
            r"〒?\d{3}-\d{4}",
        ),
    },
    "P04": {
        "name": "クレカ番号",
        # 16桁をハイフンまたはスペースで区切った形式
        # 例: 1234-5678-9012-3456 / 1234 5678 9012 3456
        "regex": re.compile(
            r"\d{4}[- ]\d{4}[- ]\d{4}[- ]\d{4}",
        ),
    },
    "P05": {
        "name": "マイナンバー",
        # 12桁をスペースまたはハイフンで区切った形式
        # 例: 1234 5678 9012 / 1234-5678-9012
        "regex": re.compile(
            r"\d{4}[- ]\d{4}[- ]\d{4}",
        ),
    },
    "P06": {
        "name": "IPアドレス",
        # IPv4: 各オクテット 0-255
        "regex": re.compile(
            r"(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)",
        ),
    },
}

# パターンの適用順序
# P04(クレカ16桁) → P05(マイナンバー12桁) の順で適用することで部分マッチを防ぐ
# P02(電話番号) → P03(郵便番号) の順で適用することで電話番号前半の誤検知を防ぐ
PATTERN_ORDER = ["P01", "P02", "P04", "P05", "P03", "P06"]


def mask_text(text: str, active_patterns: dict, mask_char: str) -> tuple:
    """テキスト内のパターンをマスキングし、検出件数を返す。

    Args:
        text: 処理対象テキスト
        active_patterns: 有効なパターン辞書
        mask_char: マスキング文字列

    Returns:
        (マスキング後テキスト, {パターンID: 件数} の辞書)
    """
    counts = defaultdict(int)

    for pattern_id in [pid for pid in PATTERN_ORDER if pid in active_patterns]:
        pattern = active_patterns[pattern_id]

        # デフォルト引数束縛でループ変数をキャプチャする
        def replace_func(m, pid=pattern_id):
            counts[pid] += 1
            return mask_char

        text = pattern["regex"].sub(replace_func, text)

    return text, dict(counts)


def print_summary(counts: dict, output_dest: str, quiet: bool) -> None:
    """サマリーレポートをstderrに出力する。

    Args:
        counts: {パターンID: 件数} の辞書
        output_dest: 出力先の説明文字列
        quiet: Trueの場合はサマリーを出力しない
    """
    if quiet:
        return

    total = sum(counts.values())
    print("[masker] 処理完了", file=sys.stderr)
    print(f"  検出件数: {total}件", file=sys.stderr)

    # 検出があったパターンのみ表示する（ID順）
    for pattern_id in PATTERN_ORDER:
        if pattern_id in counts:
            pattern_name = PATTERNS[pattern_id]["name"]
            count = counts[pattern_id]
            print(f"    {pattern_id} {pattern_name} : {count}件", file=sys.stderr)

    print(f"  出力先: {output_dest}", file=sys.stderr)


def parse_pattern_ids(value: str) -> list:
    """カンマ区切りのパターンIDリストをパースして検証する。

    Args:
        value: "P01,P02,..." 形式の文字列

    Returns:
        パターンIDのリスト
    """
    ids = [p.strip().upper() for p in value.split(",")]
    invalid = [p for p in ids if p not in PATTERNS]
    if invalid:
        print(f"[ERROR] 不正なパターンIDです: {', '.join(invalid)}", file=sys.stderr)
        sys.exit(3)
    return ids


def read_input(input_path: str) -> str:
    """入力ファイルまたはstdinからテキストを読み込む。

    Args:
        input_path: 入力ファイルパス。Noneの場合はstdinから読む

    Returns:
        読み込んだテキスト文字列
    """
    if input_path is None:
        # stdinから読み込む
        try:
            return sys.stdin.read()
        except UnicodeDecodeError:
            print("[ERROR] 非対応の文字コードです（UTF-8のみ対応）", file=sys.stderr)
            sys.exit(2)

    # ファイル拡張子チェック
    ext = os.path.splitext(input_path)[1].lower()
    if ext and ext not in SUPPORTED_EXTENSIONS:
        print(f"[ERROR] 非対応のファイル形式です: {ext}", file=sys.stderr)
        sys.exit(1)

    try:
        with open(input_path, encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        print(f"[ERROR] ファイルが見つかりません: {input_path}", file=sys.stderr)
        sys.exit(1)
    except PermissionError:
        print(f"[ERROR] ファイルを読み取れません: {input_path}", file=sys.stderr)
        sys.exit(1)
    except UnicodeDecodeError:
        print("[ERROR] 非対応の文字コードです（UTF-8のみ対応）", file=sys.stderr)
        sys.exit(2)


def write_output(text: str, output_path: str) -> str:
    """テキストを出力先に書き込む。

    Args:
        text: 出力するテキスト
        output_path: 出力ファイルパス。Noneの場合はstdoutに出力

    Returns:
        出力先の説明文字列（サマリー表示用）
    """
    if output_path is None:
        sys.stdout.write(text)
        return "stdout"

    try:
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(text)
        return output_path
    except PermissionError:
        print(f"[ERROR] 出力先に書き込めません: {output_path}", file=sys.stderr)
        sys.exit(1)


def build_active_patterns(only: str, exclude: str) -> dict:
    """CLIオプションに基づいて有効なパターン辞書を構築する。

    Args:
        only: --only オプション値（Noneの場合は全パターン対象）
        exclude: --exclude オプション値（Noneの場合は除外なし）

    Returns:
        有効なパターン辞書
    """
    active = dict(PATTERNS)

    if only:
        only_ids = parse_pattern_ids(only)
        active = {k: v for k, v in PATTERNS.items() if k in only_ids}

    if exclude:
        exclude_ids = parse_pattern_ids(exclude)
        active = {k: v for k, v in active.items() if k not in exclude_ids}

    return active


def main() -> None:
    """CLIエントリーポイント"""
    parser = argparse.ArgumentParser(
        prog="masker",
        description="テキストデータ内の個人情報・機密情報をマスキングするCLIツール",
        add_help=False,
    )
    parser.add_argument(
        "input",
        nargs="?",
        metavar="INPUT",
        help="入力ファイルパス（省略時はstdinを使用）",
    )
    parser.add_argument(
        "-o", "--output",
        metavar="PATH",
        help="出力ファイルパス（省略時はstdout）",
    )
    parser.add_argument(
        "-m", "--mask",
        metavar="TEXT",
        default="***",
        help="マスキング文字（デフォルト: ***）",
    )
    parser.add_argument(
        "--only",
        metavar="P01,P02,...",
        help="指定パターンのみ有効化",
    )
    parser.add_argument(
        "--exclude",
        metavar="P01,P02,...",
        help="指定パターンを無効化",
    )
    parser.add_argument(
        "-q", "--quiet",
        action="store_true",
        help="サマリー出力を抑制",
    )
    parser.add_argument(
        "-v", "--version",
        action="version",
        version=f"masker {VERSION}",
    )
    parser.add_argument(
        "-h", "--help",
        action="help",
        help="ヘルプを表示",
    )

    args = parser.parse_args()

    # 有効なパターンを決定する
    active_patterns = build_active_patterns(args.only, args.exclude)

    # 入力テキストを読み込む
    text = read_input(args.input)

    # マスキング処理を実行する
    masked_text, counts = mask_text(text, active_patterns, args.mask)

    # マスキング後のテキストを出力する
    output_dest = write_output(masked_text, args.output)

    # サマリーレポートを出力する
    print_summary(counts, output_dest, args.quiet)


if __name__ == "__main__":
    main()
