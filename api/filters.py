"""BPF capture filter sanitizer and Wireshark-style display filter evaluator."""
import ipaddress
import re

_SHELL_BAD = re.compile(r'[;|&$`><\n\r\0\\]')
_BPF_KEYWORDS = {
    'host', 'net', 'port', 'portrange', 'src', 'dst', 'tcp', 'udp', 'icmp',
    'icmp6', 'arp', 'ip', 'ip6', 'ether', 'vlan', 'and', 'or', 'not',
    'less', 'greater', 'proto', 'broadcast', 'multicast',
}


def validate_bpf_filter(expr: str, strict: bool = True) -> tuple[bool, str]:
    """Validate a BPF capture filter expression without invoking a shell."""
    text = (expr or '').strip()
    if not text:
        return True, ''
    if len(text) > 256:
        return False, 'BPF filter exceeds 256 characters.'
    if _SHELL_BAD.search(text):
        return False, 'BPF filter contains forbidden shell characters.'
    tokens = re.findall(r'\(|\)|[^\s()]+', text)
    depth = 0
    for tok in tokens:
        if tok == '(':
            depth += 1
            continue
        if tok == ')':
            depth -= 1
            if depth < 0:
                return False, 'Unbalanced parentheses in BPF filter.'
            continue
        if tok.startswith('-'):
            return False, f'Option-like token "{tok}" is not allowed in BPF filter.'
        if strict:
            low = tok.lower()
            if low in _BPF_KEYWORDS:
                continue
            if re.fullmatch(r'\d{1,5}(?:-\d{1,5})?', tok):
                continue
            try:
                ipaddress.ip_network(tok, strict=False)
                continue
            except ValueError:
                pass
            if re.fullmatch(r'[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}', tok):
                continue
            return False, f'Token "{tok}" rejected by strict BPF validation.'
    if depth != 0:
        return False, 'Unbalanced parentheses in BPF filter.'
    return True, ''


# ---------------------------------------------------------------------------
# Wireshark-style display filter parser & evaluator (safe, no eval())
# ---------------------------------------------------------------------------

_TOKEN_SPEC = [
    ('LPAREN', r'\('),
    ('RPAREN', r'\)'),
    ('OP', r'==|!=|>=|<=|>|<|&&|\|\|'),
    ('STR', r'"[^"]*"|\'[^\']*\''),
    ('NOT', r'!'),
    ('WORD', r'''[^\s()=!<>&|;"']+'''),
    ('SKIP', r'\s+'),
]
_TOKEN_RE = re.compile('|'.join(f'(?P<{n}>{p})' for n, p in _TOKEN_SPEC))


def _tokenize_display(expr: str) -> list[tuple[str, str]]:
    tokens = []
    pos = 0
    while pos < len(expr):
        m = _TOKEN_RE.match(expr, pos)
        if not m:
            raise ValueError(f'Unexpected character at position {pos}')
        kind = m.lastgroup
        val = m.group()
        pos = m.end()
        if kind == 'SKIP':
            continue
        if kind == 'STR':
            val = val[1:-1]
        tokens.append((kind, val))
    return tokens


def _extract_field(pkt: dict, field: str):
    f = field.lower()
    prefix = f.split('.', 1)[0]
    if prefix in ('ip', 'ipv6', 'tcp', 'udp') and not _match_bare_keyword(pkt, prefix):
        return None
    if f in ('ip.src', 'ipv6.src'):
        return pkt.get('src', '')
    if f in ('ip.dst', 'ipv6.dst'):
        return pkt.get('dst', '')
    if f in ('ip.addr', 'ipv6.addr'):
        return [pkt.get('src', ''), pkt.get('dst', '')]
    if f in ('tcp.srcport', 'udp.srcport'):
        return pkt.get('src_port')
    if f in ('tcp.dstport', 'udp.dstport'):
        return pkt.get('dst_port')
    if f in ('tcp.port', 'udp.port'):
        return [pkt.get('src_port'), pkt.get('dst_port')]
    if f == 'frame.len':
        return pkt.get('length', 0)
    if f == 'frame.number':
        return pkt.get('no', 0)
    if f.startswith('tcp.flags.'):
        flag = f.split('.')[-1].upper()
        return 1 if flag in (pkt.get('flags') or []) else 0
    if f in ('frame', 'info'):
        return f"{pkt.get('info', '')} {pkt.get('payload_preview', '')}"
    for layer in pkt.get('layers') or []:
        fields = layer.get('fields') or {}
        if f in fields:
            return fields[f]
        short = f.split('.')[-1]
        if short in fields:
            return fields[short]
    return None


def _compare(lhs, op: str, rhs: str) -> bool:
    if lhs is None:
        return False
    if isinstance(lhs, list):
        comparisons = [_compare(item, op, rhs) for item in lhs if item is not None]
        return bool(comparisons) and (all(comparisons) if op == '!=' else any(comparisons))
    if op == 'contains':
        return rhs.lower() in str(lhs).lower()
    if op in ('==', '!='):
        eq = str(lhs).lower() == rhs.lower()
        return eq if op == '==' else not eq
    try:
        lnum = float(lhs)
        rnum = float(rhs)
    except (TypeError, ValueError):
        return False
    if op == '>':
        return lnum > rnum
    if op == '>=':
        return lnum >= rnum
    if op == '<':
        return lnum < rnum
    if op == '<=':
        return lnum <= rnum
    return False


class _DisplayParser:
    def __init__(self, tokens: list[tuple[str, str]]):
        self.tokens = tokens
        self.pos = 0

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def consume(self):
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self):
        if not self.tokens:
            return lambda _pkt: True
        node = self.parse_or()
        if self.pos < len(self.tokens):
            raise ValueError(f'Unexpected token "{self.tokens[self.pos][1]}"')
        return node

    def parse_or(self):
        left = self.parse_and()
        while self.peek() and self.peek()[1].lower() in ('or', '||'):
            self.consume()
            right = self.parse_and()
            l_fn, r_fn = left, right
            left = lambda pkt, a=l_fn, b=r_fn: a(pkt) or b(pkt)
        return left

    def parse_and(self):
        left = self.parse_not()
        while self.peek() and self.peek()[1].lower() in ('and', '&&'):
            self.consume()
            right = self.parse_not()
            l_fn, r_fn = left, right
            left = lambda pkt, a=l_fn, b=r_fn: a(pkt) and b(pkt)
        return left

    def parse_not(self):
        if self.peek() and self.peek()[1].lower() in ('not', '!'):
            self.consume()
            inner = self.parse_not()
            return lambda pkt, fn=inner: not fn(pkt)
        return self.parse_primary()

    def parse_primary(self):
        tok = self.peek()
        if not tok:
            raise ValueError('Unexpected end of display filter')
        if tok[0] == 'LPAREN':
            self.consume()
            expr = self.parse_or()
            if not self.peek() or self.peek()[0] != 'RPAREN':
                raise ValueError('Missing closing parenthesis')
            self.consume()
            return expr

        if tok[0] != 'WORD' or tok[1].lower() in ('and', 'or', 'contains'):
            raise ValueError('Expected protocol or field')
        first = self.consume()[1]
        nxt = self.peek()
        if nxt and ((nxt[0] == 'OP' and nxt[1] in ('==', '!=', '>=', '<=', '>', '<')) or nxt[1].lower() == 'contains'):
            op = self.consume()[1].lower()
            rhs_tok = self.peek()
            if not rhs_tok or rhs_tok[0] not in ('WORD', 'STR'):
                raise ValueError(f'Expected value after "{op}"')
            rhs = self.consume()[1]
            if rhs_tok[0] == 'WORD' and rhs.lower() in ('and', 'or', 'not', 'contains'):
                raise ValueError('Missing comparison value')
            if op in ('>=', '<=', '>', '<') or first.lower() in ('frame.len', 'frame.number'):
                if not re.fullmatch(r'-?[0-9]+(?:\.[0-9]+)?', rhs):
                    raise ValueError('Expected a number')
            return lambda pkt, f=first, o=op, r=rhs: _compare(_extract_field(pkt, f), o, r)

        # Bare protocol or flag keyword: tcp, udp, dns, http, tls, icmp, arp, ipv4, ipv6
        kw = first.lower()
        if kw not in ('tcp', 'udp', 'icmp', 'icmpv6', 'ip', 'ipv4', 'ipv6', 'http', 'tls', 'dns', 'arp', 'raw') and not re.fullmatch(r'(?:ip|ipv6)-[0-9]+', kw):
            raise ValueError('Unknown protocol')
        return lambda pkt, k=kw: _match_bare_keyword(pkt, k)


def _match_bare_keyword(pkt: dict, kw: str) -> bool:
    proto = (pkt.get('protocol') or '').lower()
    if kw == proto:
        return True
    if kw == 'tcp' and pkt.get('src_port') is not None and any(l.get('name', '').startswith('Transmission') for l in pkt.get('layers', [])):
        return True
    if kw == 'udp' and any(l.get('name', '').startswith('User Datagram') for l in pkt.get('layers', [])):
        return True
    if kw in ('ip', 'ipv4') and any('Version 4' in l.get('name', '') for l in pkt.get('layers', [])):
        return True
    if kw == 'ipv6' and any('Version 6' in l.get('name', '') for l in pkt.get('layers', [])):
        return True
    return False


def compile_display_filter(expr: str):
    """Compile a Wireshark-style display filter into a predicate function."""
    text = (expr or '').strip()
    if not text:
        return lambda _pkt: True
    if len(text) > 512:
        raise ValueError('Display filter exceeds 512 characters.')
    tokens = _tokenize_display(text)
    return _DisplayParser(tokens).parse()
