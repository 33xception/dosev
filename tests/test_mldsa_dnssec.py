import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.rrset
import pytest

from dns.dnssectypes import Algorithm
from dns.dnssecalgs import get_algorithm_cls

from dosev.resolver import DNSResolver


def make_mldsa44_signed_response():
    zone_name = dns.name.from_text("example.com.")
    rrset = dns.rrset.from_text("example.com.", 3600, "IN", "A", "192.0.2.1")

    private_key = get_algorithm_cls(Algorithm.MLDSA44).generate()
    dnskey = private_key.public_key().to_dnskey(flags=257)
    rrsig = dns.dnssec.sign(
        rrset,
        private_key,
        zone_name,
        dnskey,
        inception=0,
        expiration=4102444800,
        verify=True,
    )

    key_rrset = dns.rrset.from_rdata(zone_name, 3600, dnskey)
    rrsig_rrset = dns.rrset.from_rdata(zone_name, 3600, rrsig)

    query = dns.message.make_query("example.com.", "A")
    response = dns.message.make_response(query)
    response.answer.append(rrset)
    response.answer.append(rrsig_rrset)
    return response, key_rrset, rrsig


@pytest.mark.asyncio
async def test_resolver_validates_real_mldsa44_rrsig():
    from dosev.cryptoinfo import check_dnssec_mldsa44_support
    supported, reason = check_dnssec_mldsa44_support()
    if not supported:
        pytest.skip(f"ML-DSA-44 stack unavailable: {reason}")
    response, key_rrset, rrsig = make_mldsa44_signed_response()
    assert rrsig.algorithm == 18
    assert len(rrsig.signature) == 2420

    resolver = DNSResolver(
        upstreams=[{"address": "192.0.2.53", "protocol": "udp"}],
        dnssec_enabled=True,
        dnssec_chain_validation=False,
        trust_anchors=None,
    )
    resolver._dnssec_raw_anchors = {
        dns.name.from_text("example.com."): key_rrset,
    }

    secure, insecure = await resolver._dnssec_validate_old(
        "example.com",
        response.to_wire(),
        dnssec_requested=True,
    )
    assert secure is True
    assert insecure is False


@pytest.mark.asyncio
async def test_udp_tc_response_falls_back_to_tcp():
    resolver = DNSResolver(
        upstreams=[{"address": "192.0.2.53", "protocol": "udp"}],
    )
    upstream = {"address": "192.0.2.53", "protocol": "udp", "port": 53}
    data = dns.message.make_query("example.com.", "A").to_wire()

    truncated = dns.message.make_response(dns.message.from_wire(data))
    truncated.flags |= dns.flags.TC

    async def fake_udp(_data, _upstream):
        return truncated.to_wire()

    async def fake_tcp(_data, _upstream):
        full = dns.message.make_response(dns.message.from_wire(data))
        full.answer.append(dns.rrset.from_text(
            "example.com.", 60, "IN", "A", "192.0.2.1"
        ))
        return full.to_wire()

    resolver._forward_udp = fake_udp
    resolver._forward_tcp = fake_tcp

    result = await resolver._try_upstream(upstream, data)
    response = dns.message.from_wire(result)
    assert not response.flags & dns.flags.TC
