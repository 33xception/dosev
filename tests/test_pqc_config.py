"""
Phase 3 - Tests for pqc_mode configuration and behavior.
"""
import ssl
import logging
from unittest.mock import patch, MagicMock
import pytest

from dosev.resolver import DNSResolver


class TestPqcModeConfig:
    """Tests for pqc_mode configuration."""

    def test_pqc_mode_default(self):
        """Test that pqc_mode defaults to 'auto'."""
        resolver = DNSResolver(
            upstreams=[{"address": "1.1.1.1", "protocol": "udp"}],
        )
        assert resolver.pqc_mode == 'auto'

    def test_pqc_mode_off(self):
        """Test that pqc_mode can be set to 'off'."""
        resolver = DNSResolver(
            upstreams=[{"address": "1.1.1.1", "protocol": "udp"}],
            pqc_mode='off',
        )
        assert resolver.pqc_mode == 'off'

    def test_pqc_mode_case_insensitive(self):
        """Test that pqc_mode is case-insensitive."""
        resolver = DNSResolver(
            upstreams=[{"address": "1.1.1.1", "protocol": "udp"}],
            pqc_mode='AUTO',
        )
        assert resolver.pqc_mode == 'auto'
        
        resolver2 = DNSResolver(
            upstreams=[{"address": "1.1.1.1", "protocol": "udp"}],
            pqc_mode='Off',
        )
        assert resolver2.pqc_mode == 'off'

    def test_pqc_mode_invalid_defaults_to_auto(self):
        """Test that invalid pqc_mode defaults to 'auto'."""
        resolver = DNSResolver(
            upstreams=[{"address": "1.1.1.1", "protocol": "udp"}],
            pqc_mode='invalid',
        )
        assert resolver.pqc_mode == 'auto'


class TestPqcModeStartupWarning:
    """Tests for real pqc_mode startup log records."""

    @pytest.fixture(autouse=True)
    def reset_startup_log(self):
        import dosev.tls as tls_module
        tls_module._startup_status_logged = set()
        yield
        tls_module._startup_status_logged = set()

    def test_auto_logs_available_group_record(self, caplog):
        from dosev.tls import get_available_groups
        groups = get_available_groups(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
        if groups is None:
            pytest.skip("SSLContext.get_groups unavailable or raised")
        if "X25519MLKEM768" not in groups:
            pytest.skip("X25519MLKEM768 absent from SSLContext.get_groups")
        with caplog.at_level(logging.INFO):
            DNSResolver(upstreams=[{"address": "1.1.1.1", "protocol": "udp"}], pqc_mode="auto")
        assert any("X25519MLKEM768 is available" in record.getMessage() for record in caplog.records)

    @pytest.mark.skipif(
        ssl.OPENSSL_VERSION_INFO < (3, 5, 0, 0, 0),
        reason="Verified ClientHello fallback wording is for OpenSSL >= 3.5",
    )
    def test_auto_without_get_groups_logs_verified_capture_on_openssl35(self, monkeypatch, caplog):
        import dosev.tls as tls_module
        monkeypatch.setattr(tls_module, "get_available_groups", lambda context: None)
        with caplog.at_level(logging.INFO):
            DNSResolver(upstreams=[{"address": "1.1.1.1", "protocol": "udp"}], pqc_mode="auto")
        assert any("hybrid offer verified on tested builds" in record.getMessage()
                   for record in caplog.records)

    def test_off_logs_aioquic_not_enforceable(self, caplog):
        with caplog.at_level(logging.WARNING):
            DNSResolver(upstreams=[{"address": "1.1.1.1", "protocol": "udp"}], pqc_mode="off")
        assert any("aioquic" in record.getMessage() and "not enforced" in record.getMessage()
                   for record in caplog.records)


class TestPqcModeReload:
    """Tests for pqc_mode reloading via update_config."""

    def test_pqc_mode_can_be_updated(self):
        """Test that pqc_mode can be updated via update_config."""
        import asyncio
        
        resolver = DNSResolver(
            upstreams=[{"address": "1.1.1.1", "protocol": "udp"}],
            pqc_mode='auto',
        )
        
        assert resolver.pqc_mode == 'auto'
        
        async def update():
            await resolver.update_config(pqc_mode='off')
            assert resolver.pqc_mode == 'off'
            
            await resolver.update_config(pqc_mode='AUTO')
            assert resolver.pqc_mode == 'auto'
        
        asyncio.run(update())

    def test_pqc_mode_invalid_on_update_defaults_to_auto(self):
        """Test that invalid pqc_mode on update defaults to 'auto'."""
        import asyncio
        
        resolver = DNSResolver(
            upstreams=[{"address": "1.1.1.1", "protocol": "udp"}],
            pqc_mode='auto',
        )
        
        async def update():
            await resolver.update_config(pqc_mode='invalid')
            assert resolver.pqc_mode == 'auto'
        
        asyncio.run(update())
