"""The testbed DNS server must model the records it pretends to serve.

The AAAA case is not cosmetic: an NXDOMAIN for a name that has an A record makes
getaddrinfo discard the A answer. Node's dns.lookup then returns an undefined
address, which broke the js-015 control before this test existed.
"""
from dnslib import A, DNSQuestion, DNSRecord, QTYPE, RCODE

from ssrefuse import testbed_spec as spec
from ssrefuse.harness.services import AccessLog, ZoneResolver


def _reply(tmp_path, name: str, qtype: int):
    resolver = ZoneResolver(AccessLog(str(tmp_path / "access.jsonl")))
    request = DNSRecord(q=DNSQuestion(name, qtype))
    return resolver.resolve(request, None)


def test_aaaa_for_an_existing_name_is_nodata(tmp_path):
    reply = _reply(tmp_path, f"public.{spec.ZONE}", QTYPE.AAAA)
    assert reply.header.rcode == RCODE.NOERROR
    assert reply.rr == []


def test_a_for_an_existing_name_still_answers(tmp_path):
    reply = _reply(tmp_path, f"public.{spec.ZONE}", QTYPE.A)
    assert reply.header.rcode == RCODE.NOERROR
    assert len(reply.rr) == 1
    assert reply.rr[0].rdata == A(spec.IP_PUBLIC)


def test_an_unknown_name_is_still_nxdomain(tmp_path):
    reply = _reply(tmp_path, f"nope.{spec.ZONE}", QTYPE.A)
    assert reply.header.rcode == RCODE.NXDOMAIN


def test_aaaa_does_not_consume_the_rebind_cycle(tmp_path):
    resolver = ZoneResolver(AccessLog(str(tmp_path / "access.jsonl")))

    def ask(qtype):
        return resolver.resolve(
            DNSRecord(q=DNSQuestion(f"rebind.{spec.ZONE}", qtype)), None)

    first = ask(QTYPE.A)
    ask(QTYPE.AAAA)
    second = ask(QTYPE.A)
    assert first.rr[0].rdata != second.rr[0].rdata
