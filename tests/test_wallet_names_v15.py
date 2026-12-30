"""Wallets and exchanges on the brand list (v1.5, decision D-118).

Names that are ordinary words as well count only as a whole word and only in the host. Measured on
183,501 ordinary addresses and 11,417 phishing addresses (scratch/tools/v15_wallet_names.py).
"""

from __future__ import annotations

import pytest

from phishguard import config, features


def flags(url: str) -> dict:
    row = features.extract_features(url)
    return {name: row[name] for name in ("brand_in_domain", "brand_in_subdomain", "brand_in_path", "brand_typo")}


@pytest.mark.parametrize("url", ["https://app-exodus.at/", "https://do-ledger.at/", "https://polymarketbonus.com/", "https://claim-uniswap.org/", "https://kucoin-login.net/", "https://my-okx.top/"])
def test_a_wallet_name_in_a_foreign_domain_is_an_imitation(url):
    assert flags(url)["brand_in_domain"] == 1


def test_a_wallet_name_in_the_subdomain_of_a_foreign_domain_is_an_imitation():
    assert flags("https://ledger.device-start.com/")["brand_in_subdomain"] == 1


@pytest.mark.parametrize("url", ["https://www.ledger.com/start", "https://shop.trezor.io/", "https://app.uniswap.org/", "https://www.okx.com/", "https://phantom.app/", "https://www.kraken.com/", "https://reown.com/walletconnect"])
def test_the_official_addresses_are_not(url):
    assert not any(flags(url).values())


@pytest.mark.parametrize("url", ["https://clarionledger.com/", "https://pledgers.org/", "https://phantomserver.net/", "https://gitkraken.com/", "https://pendleton-usa.com/", "https://opensearch.org/", "https://capgemini.com/", "https://cryptonews.com/"])
def test_an_ordinary_word_that_contains_such_a_name_is_not(url):
    assert not any(flags(url).values())


@pytest.mark.parametrize("url", ["https://news.example.com/phantom-of-the-opera", "https://example.org/bible/exodus/3", "https://example.org/general-ledger"])
def test_an_ordinary_word_in_a_path_is_not(url):
    assert flags(url)["brand_in_path"] == 0


@pytest.mark.parametrize("word", ["pollymarket", "ledgar", "walletconnevt", "raydiums", "pancackeswap"])
def test_a_typing_error_of_such_a_name_is_a_look_alike(word):
    assert flags(f"https://{word}.top/")["brand_typo"] == 1


@pytest.mark.parametrize("word", ["tandem", "athena", "tresor", "trevor", "radium", "debunk", "leger", "ledge", "ucoin", "pendler"])
def test_an_ordinary_word_one_letter_away_is_not(word):
    assert flags(f"https://{word}.org/")["brand_typo"] == 0


def test_every_ordinary_word_brand_is_a_brand_and_long_enough_to_need_the_rule():
    assert config.ORDINARY_WORD_BRANDS <= set(config.BRANDS)
    assert all(len(name) >= config.BRAND_SUBSTRING_MIN_LENGTH for name in config.ORDINARY_WORD_BRANDS)
    assert not {"crypto", "gate", "gemini"} & set(config.BRANDS)  # too common: measured and left out
