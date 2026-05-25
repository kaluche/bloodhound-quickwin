#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# @Last Modified: 2026-05-26

# pip3 install -r requirements.txt

import argparse
import datetime
import sys

from py2neo import Graph

try:
	from rich.console import Console, Group
	from rich.table import Table
	from rich.panel import Panel
	from rich.text import Text
	from rich.columns import Columns
	from rich.align import Align
	from rich import box
except ImportError:
	print("Missing dependency: pip3 install rich", file=sys.stderr)
	sys.exit(1)


console = Console(highlight=False, soft_wrap=False)

SECTION_INDEX = 0
FINDINGS = []
CATEGORY_MAP = [
	("domain admin",          ("TIER-0",      "bright_red")),
	("privileged",            ("TIER-0",      "bright_red")),
	("dcsync",                ("TIER-0",      "bright_red")),
	("enterprise admins",     ("TIER-0",      "bright_red")),
	("schema admins",         ("TIER-0",      "bright_red")),
	("kerberoast",            ("KERBEROS",    "cyan")),
	("as-rep",                ("KERBEROS",    "cyan")),
	("spn",                   ("KERBEROS",    "cyan")),
	("delegation",            ("DELEGATION",  "magenta")),
	("delegate",              ("DELEGATION",  "magenta")),
	("unconstrained",         ("DELEGATION",  "magenta")),
	("constrained",           ("DELEGATION",  "magenta")),
	("rbcd",                  ("DELEGATION",  "magenta")),
	("resource-based",        ("DELEGATION",  "magenta")),
	("adcs",                  ("ADCS",        "yellow")),
	("certtemplate",          ("ADCS",        "yellow")),
	("certificate",           ("ADCS",        "yellow")),
	("coerce",                ("RELAY",       "red")),
	("relay",                 ("RELAY",       "red")),
	("gpo",                   ("GPO",         "green")),
	("shadow credentials",    ("ACL ABUSE",   "blue")),
	("forcechangepassword",   ("ACL ABUSE",   "blue")),
	("writespn",              ("ACL ABUSE",   "blue")),
	("addself",               ("ACL ABUSE",   "blue")),
	("allextendedrights",     ("ACL ABUSE",   "blue")),
	("genericall",            ("ACL ABUSE",   "blue")),
	("genericwrite",          ("ACL ABUSE",   "blue")),
	("writeowner",            ("ACL ABUSE",   "blue")),
	("writedacl",             ("ACL ABUSE",   "blue")),
	("owns",                  ("ACL ABUSE",   "blue")),
	("writeaccountrestrictions", ("ACL ABUSE", "blue")),
	("laps",                  ("CREDENTIALS", "bright_yellow")),
	("gmsa",                  ("CREDENTIALS", "bright_yellow")),
	("smsa",                  ("CREDENTIALS", "bright_yellow")),
	("readgmsapassword",      ("CREDENTIALS", "bright_yellow")),
	("dnsadmins",             ("LATERAL",     "bright_magenta")),
	("pre-windows",           ("LATERAL",     "bright_magenta")),
	("admin to",              ("LATERAL",     "bright_magenta")),
	("adminto",               ("LATERAL",     "bright_magenta")),
	("canpsremote",           ("LATERAL",     "bright_magenta")),
	("canrdp",                ("LATERAL",     "bright_magenta")),
	("sqladmin",              ("LATERAL",     "bright_magenta")),
	("trust",                 ("TRUSTS",      "bright_cyan")),
	("sid history",           ("TRUSTS",      "bright_cyan")),
	("nopac",                 ("MISC",        "white")),
	("machineaccount",        ("MISC",        "white")),
	("relationships",         ("HEAVY",       "bright_red")),
	("shortest path",         ("HEAVY",       "bright_red")),
	("stats",                 ("STATS",       "bright_blue")),
	("enumerating domains",   ("RECON",       "bright_white")),
]


def detect_category(title):
	tl = title.lower()
	for needle, cat in CATEGORY_MAP:
		if needle in tl:
			return cat
	return ("ENUM", "white")


def parse_args():
	parser = argparse.ArgumentParser(description="Quick win for bloodhound + neo4j")
	parser.add_argument('-b', '--bolt', type=str, default="bolt://127.0.0.1:7687", help="Neo4j bolt connexion (default: bolt://127.0.0.1:7687)")
	parser.add_argument('-u', '--username', type=str, default="neo4j", help="Neo4j username (default : neo4j)")
	parser.add_argument('-p', '--password', type=str, default="neo4j", help="Neo4j password (default : neo4j)")
	parser.add_argument('-d', '--domain', type=str, default="", help="Domain filtering (default: no filtering). Case sensitive, usually UPPERCASE.")
	parser.add_argument('--heavy', action='store_true', help="Enable heavy queries (ACL, full relationships). Can take minutes.")
	parser.add_argument('-l', '--list-domains', action='store_true', help="List available domains and exit.")
	parser.add_argument('--debug', action='store_true', help="Show executed queries.")
	return parser.parse_args()


args = parse_args()


# ───────────────────────── output primitives ─────────────────────────
#
# Palette (kept small on purpose):
#   red    → critical / owned / unconstrained delegation
#   yellow → privileged (admincount)
#   cyan   → kerberos-related (SPN, ASREP)
#   green  → enabled principal name
#   dim    → disabled / metadata
#   white  → default content

OWNED_SRC = "[red]\\[OWNED][/red]"
OWNED_DST = "[red]\\[OWNED][/red]"
ADMIN     = "[yellow]\\[ADMIN][/yellow]"
SPN_CHIP  = "[cyan]\\[SPN][/cyan]"
ASREP     = "[cyan]\\[ASREP][/cyan]"
UNCONS    = "[red]\\[UNCONSTRAINED][/red]"


def print_banner():
	now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
	dom = args.domain or "all domains"
	mode = "heavy" if args.heavy else "fast"
	body = Text.from_markup(
		f"[bold bright_white]BloodHound QuickWin[/bold bright_white]   [dim]·[/dim]   "
		f"[dim]author[/dim] [white]@kaluche_[/white]\n"
		f"[dim]target[/dim] [cyan]{args.bolt}[/cyan]   "
		f"[dim]user[/dim] [cyan]{args.username}[/cyan]   "
		f"[dim]domain[/dim] [yellow]{dom}[/yellow]   "
		f"[dim]mode[/dim] [magenta]{mode}[/magenta]   "
		f"[dim]ts[/dim] [white]{now}[/white]"
	)
	console.print()
	console.print(Panel(body, box=box.HEAVY, border_style="bright_blue",
	                    padding=(1, 2), expand=False))
	console.print()


CURRENT_COLOR = "white"
CURRENT_CAT = "ENUM"


def print_title(t):
	global SECTION_INDEX, CURRENT_COLOR, CURRENT_CAT
	SECTION_INDEX += 1
	cat, color = detect_category(t)
	CURRENT_COLOR = color
	CURRENT_CAT = cat
	idx = f"[dim]{SECTION_INDEX:02d}[/dim]"
	badge = f"[reverse {color}] {cat:<11}[/reverse {color}]"
	console.print()
	console.print(f"{idx}  {badge}  [bold bright_white]{t}[/bold bright_white]")
	console.print(f"[{color}]" + "━" * 90 + f"[/{color}]")


def print_footer(n):
	FINDINGS.append((SECTION_INDEX, CURRENT_CAT, CURRENT_COLOR, n))
	plural = "entry" if n == 1 else "entries"
	console.print(f"   [dim]└─[/dim] [bold {CURRENT_COLOR}]{n}[/bold {CURRENT_COLOR}] [dim]{plural}[/dim]")


def print_no():
	FINDINGS.append((SECTION_INDEX, CURRENT_CAT, CURRENT_COLOR, 0))
	console.print("   [dim]∅  no entries[/dim]")


def print_query_error(e):
	console.print(f"  [red]! query error:[/red] [dim]{e}[/dim]")


def print_debug(q):
	if args.debug:
		console.print(Panel(Text(q.strip(), style="dim"), border_style="dim",
		                    title="[dim]cypher[/dim]", title_align="left",
		                    box=box.MINIMAL, expand=False))


def safe_run(query):
	try:
		return g.run(query).to_table()
	except Exception as e:
		print_query_error(e)
		return None


# ───────────────────────── cell + table helpers ─────────────────────────

def make_table(*cols):
	t = Table(
		box=box.SIMPLE_HEAD,
		header_style=f"bold {CURRENT_COLOR}",
		border_style="grey30",
		show_edge=False,
		pad_edge=False,
		expand=False,
		row_styles=["", "on grey7"],
		padding=(0, 1),
	)
	for c in cols:
		label, opts = (c if isinstance(c, tuple) else (c, {}))
		t.add_column(label, **opts)
	return t


def name_cell(name, enabled):
	name = name or "?"
	if enabled is False:
		return Text(name, style="dim strike")
	if enabled is True:
		return Text(name, style="green")
	return Text(name, style="white")


def state_cell(enabled):
	if enabled is False:
		return Text("disabled", style="dim")
	if enabled is True:
		return Text("enabled", style="green")
	return Text("group", style="cyan")


def tags(*chips):
	return Text.from_markup(" ".join(c for c in chips if c))


def chip_if(cond, chip):
	return chip if cond else ""


# ───────────────────────── generic runners ─────────────────────────

def run_edges(title, query, edge_default=None):
	"""Rows: src, edge, dst, src_owned, dst_owned, [dst_admincount]."""
	print_title(title)
	print_debug(query)
	rows = safe_run(query)
	if rows is None:
		return
	if not rows:
		print_no()
		return
	t = make_table(
		("Source", {"style": "green"}),
		("Edge",   {"style": "magenta", "no_wrap": True}),
		("Target", {"style": "green"}),
		("Tags",   {}),
	)
	for r in rows:
		src = r[0] or "?"
		edge = r[1] or edge_default or "?"
		dst = r[2] or "?"
		so = bool(r[3]) if len(r) > 3 and r[3] is not None else False
		do = bool(r[4]) if len(r) > 4 and r[4] is not None else False
		dac = bool(r[5]) if len(r) > 5 and r[5] is not None else False
		t.add_row(
			Text(src, style="green"),
			Text(str(edge), style="magenta"),
			Text(dst, style="green"),
			tags(chip_if(so, OWNED_SRC), chip_if(dac, ADMIN), chip_if(do, OWNED_DST)),
		)
	console.print(t)
	print_footer(len(rows))


def run_principals(title, query, kind=None):
	"""Rows: name, enabled, owned, [extra_tag]."""
	print_title(title)
	print_debug(query)
	rows = safe_run(query)
	if rows is None:
		return
	if not rows:
		print_no()
		return
	cols = [("Name", {}), ("State", {"no_wrap": True})]
	if kind:
		cols.append(("Kind", {"style": "blue"}))
	cols.append(("Tags", {}))
	t = make_table(*cols)
	for r in rows:
		name = r[0]
		enabled = r[1] if len(r) > 1 else None
		owned = bool(r[2]) if len(r) > 2 and r[2] is not None else False
		extra = r[3] if len(r) > 3 else None
		row = [name_cell(name, enabled), state_cell(enabled)]
		if kind:
			row.append(Text(str(kind), style="blue"))
		row.append(tags(chip_if(owned, OWNED_SRC), f"[magenta]{extra}[/magenta]" if extra else ""))
		t.add_row(*row)
	console.print(t)
	print_footer(len(rows))


# ───────────────────────── timestamps ─────────────────────────

def checktimestamp(val):
	val = str(val).split(".")[0]
	if val == "-1":
		return "[red]NEVER[/red]"
	try:
		delta = datetime.datetime.now() - datetime.datetime.fromtimestamp(int(val))
	except Exception:
		return "?"
	if delta > datetime.timedelta(days=365 * 10): return "[red]>10y[/red]"
	if delta > datetime.timedelta(days=365 * 5):  return "[red]>5y[/red]"
	if delta > datetime.timedelta(days=365 * 3):  return "[red]>3y[/red]"
	if delta > datetime.timedelta(days=365 * 2):  return "[magenta]>2y[/magenta]"
	if delta > datetime.timedelta(days=365 * 1):  return "[magenta]>1y[/magenta]"
	return "[green]<1y[/green]"


def stats_return_count(query):
	req = g.run(query).to_table()
	return req[0][0]


# ───────────────────────── db connect ─────────────────────────

try:
	g = Graph(args.bolt, auth=(args.username, args.password))
except Exception as e:
	console.print(f"[bold red]neo4j connection failed:[/bold red] {e}")
	sys.exit(1)

print_banner()


# ───────────────────────── domain filter ─────────────────────────

if args.domain:
	domain_query = ' {{domain: "{}"}}'.format(args.domain)
else:
	domain_query = ""


# ───────────────────────── list domains ─────────────────────────

if args.list_domains:
	print_title("Enumerating domains")
	query = "MATCH (d:Domain) RETURN d.name AS name ORDER BY d.name ASC"
	print_debug(query)
	rows = safe_run(query) or []
	if not rows:
		print_no()
	else:
		t = make_table(("Domain", {"style": "green"}))
		for u in rows:
			t.add_row(u[0] or "?")
		console.print(t)
		print_footer(len(rows))
	sys.exit(0)


# ───────────────────────── Domain Admins (recursive) ─────────────────────────

print_title("Enumerating all domain admins (rid:512|519|544) (recursive)")
query = """MATCH p=(n:Group{dq})<-[:MemberOf*1..]-(m)
	WHERE n.objectid =~ ".*(?i)S-1-5-.*-(512|519|544)"
	RETURN DISTINCT m.name AS name, m.enabled AS enabled, m.hasspn AS hasspn,
	       m.dontreqpreauth AS dontreqpreauth, m.unconstraineddelegation AS uncons,
	       m.lastlogontimestamp AS lastlog, m.owned AS owned
	ORDER BY m.enabled DESC, m.name
	""".replace("{dq}", domain_query)
print_debug(query)
rows = safe_run(query)
if rows is None:
	pass
elif not rows:
	print_no()
else:
	t = make_table(
		("Principal", {}),
		("State", {"no_wrap": True}),
		("Tags", {}),
	)
	for u in rows:
		name, enabled, spn, asrep, uncons, lastlog, owned = u
		t.add_row(
			name_cell(name, enabled),
			state_cell(enabled),
			tags(
				chip_if(spn, SPN_CHIP),
				chip_if(asrep, ASREP),
				chip_if(uncons, UNCONS),
				f"[cyan]last:{checktimestamp(lastlog)}[/cyan]" if lastlog else "",
				chip_if(owned, OWNED_SRC),
			),
		)
	console.print(t)
	print_footer(len(rows))


# ───────────────────────── Privileged SPN ─────────────────────────

run_principals(
	"Enumerating privileged SPN (members of 512|544 with SPN)",
	"""MATCH p=(n:Group{dq})<-[:MemberOf*1..]-(m{dq})
		WHERE n.objectid =~ ".*(?i)S-1-5-.*-(512|544)" AND m.hasspn = TRUE
		RETURN DISTINCT m.name AS name, m.enabled AS enabled, m.owned AS owned
		ORDER BY m.enabled DESC, m.name
		""".replace("{dq}", domain_query),
	kind="SPN-DA",
)

run_principals(
	"Enumerating privileged AS-REP roastable (members of 512|544 with dontreqpreauth)",
	"""MATCH p=(n:Group{dq})<-[:MemberOf*1..]-(m{dq})
		WHERE n.objectid =~ ".*(?i)S-1-5-.*-(512|544)" AND m.dontreqpreauth = TRUE
		RETURN DISTINCT m.name AS name, m.enabled AS enabled, m.owned AS owned
		ORDER BY m.enabled DESC, m.name
		""".replace("{dq}", domain_query),
	kind="ASREP-DA",
)


# ───────────────────────── Generic users with SPN / ASREP / Unconstrained ─────────────────────────

def _users_with_flag(title, where_clause, kind):
	print_title(title)
	query = """MATCH (u:User{dq})
		WHERE {wh}
		RETURN u.name AS name, u.enabled AS enabled, u.admincount AS admincount, u.owned AS owned
		ORDER BY u.enabled DESC, u.name
		""".replace("{dq}", domain_query).replace("{wh}", where_clause)
	print_debug(query)
	rows = safe_run(query)
	if rows is None: return
	if not rows: print_no(); return
	t = make_table(("User", {}), ("State", {"no_wrap": True}), ("Kind", {"style": "blue"}), ("Tags", {}))
	for u in rows:
		name, enabled, admincount, owned = u
		t.add_row(
			name_cell(name, enabled),
			state_cell(enabled),
			Text(kind, style="blue"),
			tags(chip_if(admincount, ADMIN), chip_if(owned, OWNED_SRC)),
		)
	console.print(t)
	print_footer(len(rows))


_users_with_flag("Enumerating all SPN (Kerberoastable users)", "u.hasspn = TRUE", "SPN")
_users_with_flag("Enumerating all AS-REP roastable users", "u.dontreqpreauth = TRUE", "ASREP")
_users_with_flag("Enumerating unconstrained user accounts", "u.unconstraineddelegation = TRUE", "UNCONS")


# ───────────────────────── Constrained delegation (users / computers) ─────────────────────────

def _constrained(title, label, node_type):
	print_title(title)
	query = """MATCH (u:{nt}{dq})
		WHERE u.allowedtodelegate <> "null"
		RETURN u.name AS name, u.enabled AS enabled, u.admincount AS admincount,
		       u.allowedtodelegate AS targets, u.owned AS owned
		ORDER BY u.enabled DESC, u.name
		""".replace("{dq}", domain_query).replace("{nt}", node_type)
	print_debug(query)
	rows = safe_run(query)
	if rows is None: return
	if not rows: print_no(); return
	t = make_table(
		(label, {}),
		("State", {"no_wrap": True}),
		("Delegates to", {"style": "magenta"}),
		("Tags", {}),
	)
	for u in rows:
		name, enabled, admincount, targets, owned = u
		dele = ", ".join(targets) if isinstance(targets, list) else (str(targets) if targets and targets != "null" else "")
		t.add_row(
			name_cell(name, enabled),
			state_cell(enabled),
			Text(dele, style="magenta"),
			tags(chip_if(admincount, ADMIN), chip_if(owned, OWNED_SRC)),
		)
	console.print(t)
	print_footer(len(rows))


_constrained("Enumerating constrained user accounts", "User", "User")
_constrained("Enumerating constrained computers", "Computer", "Computer")


# ───────────────────────── Unconstrained computers (DC + non-DC) ─────────────────────────

def _unconstrained_computers(title, query):
	print_title(title)
	print_debug(query)
	rows = safe_run(query)
	if rows is None: return
	if not rows: print_no(); return
	t = make_table(("Computer", {}), ("State", {"no_wrap": True}), ("OS", {"style": "blue"}), ("Tags", {}))
	for u in rows:
		name, enabled, os_, owned = u
		t.add_row(
			name_cell(name, enabled),
			state_cell(enabled),
			Text(os_ or "", style="blue"),
			tags(chip_if(owned, OWNED_SRC)),
		)
	console.print(t)
	print_footer(len(rows))


_unconstrained_computers(
	"Enumerating unconstrained computers (DC)",
	"""MATCH (dc:Computer{dq})-[r1:MemberOf*0..]->(g1:Group{dq})
		WHERE g1.objectid =~ "S-1-5-.*-516" AND dc.unconstraineddelegation = TRUE
		RETURN DISTINCT dc.name AS name, dc.enabled AS enabled,
		       dc.operatingsystem AS os, dc.owned AS owned
		ORDER BY dc.enabled DESC, dc.name
		""".replace("{dq}", domain_query),
)

_unconstrained_computers(
	"Enumerating unconstrained computers (not a DC)",
	"""MATCH (dc:Computer{dq})-[r1:MemberOf*0..]->(g1:Group{dq})
		WHERE g1.objectid =~ "S-1-5-.*-516" WITH COLLECT(dc) AS exclude
		MATCH p=(c:Computer{dq}) WHERE NOT c IN exclude
		AND c.unconstraineddelegation = TRUE
		RETURN DISTINCT c.name AS name, c.enabled AS enabled,
		       c.operatingsystem AS os, c.owned AS owned
		ORDER BY c.enabled DESC, c.name
		""".replace("{dq}", domain_query),
)


# ───────────────────────── RBCD abuse (existing AllowedToAct) ─────────────────────────

print_title("Resource-Based Constrained Delegation abuse (existing AllowedToAct)")
query = """MATCH p=(m{dq})-[r:AllowedToAct]->(n{dq})
	RETURN m.name AS src, n.name AS dst, m.owned AS sown, n.owned AS down
	ORDER BY m.name, n.name
	""".replace("{dq}", domain_query)
print_debug(query)
rows = safe_run(query)
if rows is None:
	pass
elif not rows:
	print_no()
else:
	t = make_table(("Source", {"style": "green"}),
	               ("Target", {"style": "green"}),
	               ("Tags", {}))
	for u in rows:
		src, dst, sown, down = u
		t.add_row(
			Text(src or "?", style="green"),
			Text(dst or "?", style="green"),
			tags(chip_if(sown, OWNED_SRC), chip_if(down, OWNED_DST)),
		)
	console.print(t)
	print_footer(len(rows))


# ───────────────────────── Can configure RBCD ─────────────────────────

run_edges(
	"Can configure Resource-Based Constrained Delegation (non-admin sources)",
	"""MATCH (admins{dq})-[r1:MemberOf*0..]->(g1:Group{dq})
		WHERE g1.objectid =~ "(?i).*S-1-5-.*-(512|516|518|519|520|544|548|549|551|553)"
			OR g1.objectid =~ "(?i).*S-1-5-9.*"
			OR g1.name =~ "EXCHANGE WINDOWS PERMISSIONS@.*"
			OR g1.name =~ "EXCHANGE ORGANIZATION ADMINISTRATORS@.*"
			OR g1.name =~ "EXCHANGE SERVERS@.*"
			OR g1.name =~ "EXCHANGE ENTERPRISE SERVERS@.*"
			OR g1.name =~ "ORGANIZATION MANAGEMENT@.*"
			OR g1.name =~ "DNSADMINS@.*"
			WITH COLLECT(admins) AS exclude
		MATCH p=(m{dq})-[r:AddAllowedToAct|GenericAll|GenericWrite|Owns|WriteAccountRestrictions|WriteDacl|WriteOwner|AllExtendedRights]->(n{dq})
		WHERE NOT m IN exclude
		UNWIND r AS rr
		RETURN m.name AS src, type(rr) AS edge, n.name AS dst, m.owned AS sown, n.owned AS down
		ORDER BY m.name, n.name
		""".replace("{dq}", domain_query),
)


# ───────────────────────── Non-Admins DCSYNC ─────────────────────────

print_title("Non-admins who can DCSYNC")
query = """MATCH (admins{dq})-[r1:MemberOf*0..]->(g1:Group{dq})
	WHERE g1.objectid =~ "(?i).*S-1-5-.*-(512|516|518|519|520|544|548|549|551|553)"
		OR g1.name =~ "EXCHANGE WINDOWS PERMISSIONS@.*"
		OR g1.name =~ "EXCHANGE ORGANIZATION ADMINISTRATORS@.*"
		OR g1.name =~ "EXCHANGE SERVERS@.*"
		OR g1.name =~ "EXCHANGE ENTERPRISE SERVERS@.*"
		OR g1.name =~ "ORGANIZATION MANAGEMENT@.*"
		OR g1.name =~ "DNSADMINS@.*"
		WITH COLLECT(admins) AS exclude
	MATCH p=(n1{dq})-[:MemberOf|GetChanges|GetChangesAll*0..]->(u:Domain{dq})
	WHERE NOT n1 IN exclude AND (n1:Computer OR n1:User)
	RETURN DISTINCT n1.name AS name, n1.enabled AS enabled, u.name AS domain, n1.owned AS owned
	ORDER BY u.name, n1.name
	""".replace("{dq}", domain_query)
print_debug(query)
rows = safe_run(query)
if rows is None:
	pass
elif not rows:
	print_no()
else:
	t = make_table(("Principal", {}), ("State", {"no_wrap": True}),
	               ("Target Domain", {"style": "magenta"}), ("Tags", {}))
	for u in rows:
		name, enabled, domain, owned = u
		t.add_row(
			name_cell(name, enabled),
			state_cell(enabled),
			Text(domain or "", style="magenta"),
			tags(chip_if(owned, OWNED_SRC)),
		)
	console.print(t)
	print_footer(len(rows))


# ───────────────────────── LAPS readers ─────────────────────────

print_title("LAPS Readers (ReadLAPSPassword)")
query = """MATCH (g{dq})
		MATCH (u:Computer{dq})
		MATCH p=allShortestPaths((g)-[r:ReadLAPSPassword*1..]->(u))
		WHERE u <> g
		UNWIND r AS rr
		RETURN g.name AS reader, u.name AS computer, type(rr) AS edge,
		       u.admincount AS dac, g.owned AS sown, u.owned AS down
		""".replace("{dq}", domain_query)
print_debug(query)
rows = safe_run(query)
if rows is None:
	pass
elif not rows:
	print_no()
else:
	t = make_table(("Reader", {"style": "green"}),
	               ("Edge", {"style": "magenta", "no_wrap": True}),
	               ("Computer", {"style": "green"}),
	               ("Tags", {}))
	for u in rows:
		reader, computer, edge, dac, sown, down = u
		t.add_row(
			Text(reader or "?", style="green"),
			Text(edge or "?", style="magenta"),
			Text(computer or "?", style="green"),
			tags(chip_if(sown, OWNED_SRC), chip_if(dac, ADMIN), chip_if(down, OWNED_DST)),
		)
	console.print(t)
	print_footer(len(rows))


# ───────────────────────── ShadowCredentials ─────────────────────────

run_edges(
	"Shadow Credentials (AddKeyCredentialLink) - non-admin principals",
	"""MATCH (admins{dq})-[:MemberOf*0..]->(g1:Group{dq})
		WHERE g1.objectid =~ "(?i).*S-1-5-.*-(512|516|518|519|520|544|548|549|551|553)"
		WITH COLLECT(admins) AS exclude
		MATCH p=(m{dq})-[r:AddKeyCredentialLink]->(n{dq})
		WHERE NOT m IN exclude
		RETURN m.name AS src, "AddKeyCredentialLink" AS edge, n.name AS dst,
		       m.owned AS sown, n.owned AS down, n.admincount AS dac
		ORDER BY m.name, n.name
		""".replace("{dq}", domain_query),
)


# ───────────────────────── ForceChangePassword ─────────────────────────

run_edges(
	"ForceChangePassword - principals who can reset another user's password",
	"""MATCH (admins{dq})-[:MemberOf*0..]->(g1:Group{dq})
		WHERE g1.objectid =~ "(?i).*S-1-5-.*-(512|516|518|519|520|544|548|549|551|553)"
		WITH COLLECT(admins) AS exclude
		MATCH p=(m{dq})-[r:ForceChangePassword]->(n:User{dq})
		WHERE NOT m IN exclude
		RETURN m.name AS src, "ForceChangePassword" AS edge, n.name AS dst,
		       m.owned AS sown, n.owned AS down, n.admincount AS dac
		ORDER BY m.name, n.name
		""".replace("{dq}", domain_query),
)


# ───────────────────────── WriteSPN ─────────────────────────

run_edges(
	"WriteSPN - targeted Kerberoast (set SPN on a user, then roast)",
	"""MATCH p=(m{dq})-[r:WriteSPN]->(n{dq})
		RETURN m.name AS src, "WriteSPN" AS edge, n.name AS dst,
		       m.owned AS sown, n.owned AS down, n.admincount AS dac
		ORDER BY m.name, n.name
		""".replace("{dq}", domain_query),
)


# ───────────────────────── AddSelf ─────────────────────────

run_edges(
	"AddSelf - principals who can add themselves to a group",
	"""MATCH p=(m{dq})-[r:AddSelf]->(n:Group{dq})
		RETURN m.name AS src, "AddSelf" AS edge, n.name AS dst,
		       m.owned AS sown, n.owned AS down
		ORDER BY m.name, n.name
		""".replace("{dq}", domain_query),
)


# ───────────────────────── AllExtendedRights ─────────────────────────

run_edges(
	"AllExtendedRights - non-admin sources",
	"""MATCH (admins{dq})-[:MemberOf*0..]->(g1:Group{dq})
		WHERE g1.objectid =~ "(?i).*S-1-5-.*-(512|516|518|519|520|544|548|549|551|553)"
		WITH COLLECT(admins) AS exclude
		MATCH p=(m{dq})-[r:AllExtendedRights]->(n{dq})
		WHERE NOT m IN exclude
		RETURN m.name AS src, "AllExtendedRights" AS edge, n.name AS dst,
		       m.owned AS sown, n.owned AS down, n.admincount AS dac
		ORDER BY m.name, n.name
		""".replace("{dq}", domain_query),
)


# ───────────────────────── Individual high-impact ACLs ─────────────────────────

for edge_name in ["GenericAll", "GenericWrite", "WriteOwner", "WriteDacl", "Owns", "WriteAccountRestrictions"]:
	run_edges(
		"{} - non-admin sources".format(edge_name),
		"""MATCH (admins{dq})-[:MemberOf*0..]->(g1:Group{dq})
			WHERE g1.objectid =~ "(?i).*S-1-5-.*-(512|516|518|519|520|544|548|549|551|553)"
			WITH COLLECT(admins) AS exclude
			MATCH p=(m{dq})-[r:EDGE]->(n{dq})
			WHERE NOT m IN exclude AND m <> n
			RETURN m.name AS src, "EDGE" AS edge, n.name AS dst,
			       m.owned AS sown, n.owned AS down, n.admincount AS dac
			ORDER BY m.name, n.name
			""".replace("{dq}", domain_query).replace("EDGE", edge_name),
	)


# ───────────────────────── ADCS ESCs ─────────────────────────

ADCS_EDGES = [
	("ADCSESC1",  "ESC1: SAN+ClientAuth+Enrollee_Supplies_Subject"),
	("ADCSESC3",  "ESC3: Enrollment Agent template abuse"),
	("ADCSESC4",  "ESC4: Vulnerable template ACL"),
	("ADCSESC6a", "ESC6a: EDITF_ATTRIBUTESUBJECTALTNAME2"),
	("ADCSESC6b", "ESC6b: ESC6 variant w/ strong cert mapping"),
	("ADCSESC7",  "ESC7: ManageCA / ManageCertificates"),
	("ADCSESC9a", "ESC9a: no security extension + UPN mapping"),
	("ADCSESC9b", "ESC9b: no security extension + DNS mapping"),
	("ADCSESC10a","ESC10a: weak cert mapping (UPN)"),
	("ADCSESC10b","ESC10b: weak cert mapping (DNS)"),
	("ADCSESC13", "ESC13: OID group link abuse"),
]
for edge_name, desc in ADCS_EDGES:
	run_edges(
		"ADCS {} - {}".format(edge_name, desc),
		"""MATCH p=(m{dq})-[r:EDGE]->(n{dq})
			RETURN m.name AS src, "EDGE" AS edge, n.name AS dst,
			       m.owned AS sown, n.owned AS down
			ORDER BY m.name, n.name
			""".replace("{dq}", domain_query).replace("EDGE", edge_name),
	)


# ───────────────────────── Coerce + relay ─────────────────────────

for edge_name, desc in [
	("CoerceAndRelayNTLMToADCS",  "ESC8: coerce + relay to AD CS HTTP"),
	("CoerceAndRelayNTLMToLDAP",  "coerce + relay to LDAP"),
	("CoerceAndRelayNTLMToLDAPS", "coerce + relay to LDAPS"),
	("CoerceAndRelayNTLMToSMB",   "coerce + relay to SMB"),
	("CoerceToTGT",               "coerce auth to TGT (unconstrained delegation)"),
]:
	run_edges(
		"Relay/Coerce - {} ({})".format(edge_name, desc),
		"""MATCH p=(m{dq})-[r:EDGE]->(n{dq})
			RETURN m.name AS src, "EDGE" AS edge, n.name AS dst,
			       m.owned AS sown, n.owned AS down
			ORDER BY m.name, n.name
			""".replace("{dq}", domain_query).replace("EDGE", edge_name),
	)


# ───────────────────────── ADCS enroll / manage / ACL ─────────────────────────

run_edges(
	"ADCS - Enroll rights on certificate templates",
	"""MATCH p=(m{dq})-[r:Enroll]->(n:CertTemplate{dq})
		RETURN m.name AS src, "Enroll" AS edge, n.name AS dst,
		       m.owned AS sown, n.owned AS down
		ORDER BY n.name, m.name
		""".replace("{dq}", domain_query),
)

run_edges(
	"ADCS - ManageCA / ManageCertificates (ESC7)",
	"""MATCH p=(m{dq})-[r:ManageCA|ManageCertificates]->(n{dq})
		UNWIND r AS rr
		RETURN m.name AS src, type(rr) AS edge, n.name AS dst,
		       m.owned AS sown, n.owned AS down
		ORDER BY m.name, n.name
		""".replace("{dq}", domain_query),
)

run_edges(
	"ADCS - WriteOwner/WriteDacl/Owns on CertTemplate/EnterpriseCA/NTAuthStore/RootCA (ESC4/ESC5)",
	"""MATCH p=(m{dq})-[r:WriteOwner|WriteOwnerLimitedRights|WriteDacl|Owns|GenericAll|GenericWrite]->(n{dq})
		WHERE n:CertTemplate OR n:EnterpriseCA OR n:NTAuthStore OR n:RootCA OR n:AIACA OR n:IssuancePolicy
		UNWIND r AS rr
		RETURN m.name AS src, type(rr) AS edge, n.name AS dst,
		       m.owned AS sown, n.owned AS down
		ORDER BY m.name, n.name
		""".replace("{dq}", domain_query),
)


# ───────────────────────── GPO abuse ─────────────────────────

run_edges(
	"GPO Abuse - principals with write rights on GPOs",
	"""MATCH (admins{dq})-[:MemberOf*0..]->(g1:Group{dq})
		WHERE g1.objectid =~ "(?i).*S-1-5-.*-(512|516|518|519|520|544|548|549|551|553)"
		WITH COLLECT(admins) AS exclude
		MATCH p=(m{dq})-[r:GenericAll|GenericWrite|WriteDacl|WriteOwner|Owns|WriteGPLink]->(gpo:GPO{dq})
		WHERE NOT m IN exclude
		UNWIND r AS rr
		RETURN m.name AS src, type(rr) AS edge, gpo.name AS dst,
		       m.owned AS sown, gpo.owned AS down
		ORDER BY m.name, gpo.name
		""".replace("{dq}", domain_query),
)

run_edges(
	"GPO Abuse - GPOs linked to OUs containing privileged objects",
	"""MATCH p=(gpo:GPO{dq})-[:GPLink]->(c)<-[:Contains*1..]-(ou:OU{dq})
		WITH gpo, c
		MATCH (c)<-[:Contains*1..]-(t)
		WHERE t.admincount = TRUE OR t:Computer
		RETURN DISTINCT gpo.name AS src, "GPLink" AS edge, t.name AS dst,
		       gpo.owned AS sown, t.owned AS down, t.admincount AS dac
		ORDER BY gpo.name
		LIMIT 200
		""".replace("{dq}", domain_query),
)


# ───────────────────────── DnsAdmins ─────────────────────────

run_principals(
	"DnsAdmins members (RCE on DC via ServerLevelPluginDll)",
	"""MATCH p=(g:Group{dq})<-[:MemberOf*1..]-(m{dq})
		WHERE g.name =~ "(?i)DNSADMINS@.*"
		RETURN DISTINCT m.name AS name, m.enabled AS enabled, m.owned AS owned
		ORDER BY m.enabled DESC, m.name
		""".replace("{dq}", domain_query),
	kind="DnsAdmin",
)

run_principals(
	"Pre-Windows 2000 Compatible Access members (anon enum risk)",
	"""MATCH p=(g:Group{dq})<-[:MemberOf*1..]-(m{dq})
		WHERE g.objectid =~ "(?i).*S-1-5-32-554"
		RETURN DISTINCT m.name AS name, m.enabled AS enabled, m.owned AS owned
		ORDER BY m.enabled DESC, m.name
		""".replace("{dq}", domain_query),
	kind="PreWin2k",
)


# ───────────────────────── Tier-0 / privileged groups ─────────────────────────

TIER0_GROUPS = [
	("Enterprise Admins",       "S-1-5-.*-519"),
	("Schema Admins",           "S-1-5-.*-518"),
	("Account Operators",       "S-1-5-32-548"),
	("Backup Operators",        "S-1-5-32-551"),
	("Print Operators",         "S-1-5-32-550"),
	("Server Operators",        "S-1-5-32-549"),
	("Remote Desktop Users",    "S-1-5-32-555"),
	("Remote Management Users", "S-1-5-32-580"),
	("Distributed COM Users",   "S-1-5-32-562"),
	("Cert Publishers",         "S-1-5-.*-517"),
	("Protected Users",         "S-1-5-.*-525"),
]
for label, sid_re in TIER0_GROUPS:
	run_principals(
		"Privileged group members: {}".format(label),
		"""MATCH p=(g:Group{dq})<-[:MemberOf*1..]-(m{dq})
			WHERE g.objectid =~ "(?i).*REGEX"
			RETURN DISTINCT m.name AS name, m.enabled AS enabled, m.owned AS owned
			ORDER BY m.enabled DESC, m.name
			""".replace("{dq}", domain_query).replace("REGEX", sid_re),
		kind=label,
	)


# ───────────────────────── GMSA / SMSA ─────────────────────────

run_edges(
	"ReadGMSAPassword - principals who can read gMSA password",
	"""MATCH p=(m{dq})-[r:ReadGMSAPassword]->(n{dq})
		RETURN m.name AS src, "ReadGMSAPassword" AS edge, n.name AS dst,
		       m.owned AS sown, n.owned AS down
		ORDER BY m.name, n.name
		""".replace("{dq}", domain_query),
)

run_edges(
	"DumpSMSAPassword - principals who can dump sMSA password",
	"""MATCH p=(m{dq})-[r:DumpSMSAPassword]->(n{dq})
		RETURN m.name AS src, "DumpSMSAPassword" AS edge, n.name AS dst,
		       m.owned AS sown, n.owned AS down
		ORDER BY m.name, n.name
		""".replace("{dq}", domain_query),
)


# ───────────────────────── SyncLAPSPassword (Windows LAPS) ─────────────────────────

run_edges(
	"SyncLAPSPassword - principals with SyncLAPSPassword (Windows LAPS)",
	"""MATCH p=(m{dq})-[r:SyncLAPSPassword]->(n:Computer{dq})
		RETURN m.name AS src, "SyncLAPSPassword" AS edge, n.name AS dst,
		       m.owned AS sown, n.owned AS down
		ORDER BY m.name, n.name
		""".replace("{dq}", domain_query),
)


# ───────────────────────── Domain trusts (BUG FIXED with AS aliases) ─────────────────────────

run_edges(
	"Domain Trusts - TrustedBy / SameForestTrust (cross-domain abuse surface)",
	"""MATCH p=(d1:Domain)-[r:TrustedBy|SameForestTrust|CrossForestTrust|AbuseTGTDelegation|SpoofSIDHistoryBlocked]->(d2:Domain)
		UNWIND r AS rr
		RETURN d1.name AS src, type(rr) AS edge, d2.name AS dst,
		       false AS sown, false AS down
		ORDER BY d1.name, d2.name
		""",
)


# ───────────────────────── SID history (child -> parent) ─────────────────────────

run_edges(
	"Child-to-Parent path - HasSIDHistory / SpoofSIDHistory (ExtraSidHistory abuse)",
	"""MATCH p=(m{dq})-[r:HasSIDHistory|SpoofSIDHistory]->(n{dq})
		UNWIND r AS rr
		RETURN m.name AS src, type(rr) AS edge, n.name AS dst,
		       m.owned AS sown, n.owned AS down
		ORDER BY m.name, n.name
		""".replace("{dq}", domain_query),
)


# ───────────────────────── noPAC / MachineAccountQuota ─────────────────────────

print_title("noPAC pre-req - ms-DS-MachineAccountQuota (default 10 = abusable)")
query = """MATCH (d:Domain{dq})
	RETURN d.name AS name, d.machineaccountquota AS quota
	""".replace("{dq}", domain_query)
print_debug(query)
rows = safe_run(query)
if rows is None:
	pass
elif not rows:
	print_no()
else:
	t = make_table(("Domain", {"style": "green"}),
	               ("MAQ", {"style": "yellow", "justify": "right"}),
	               ("Note", {}))
	for u in rows:
		domain, quota = u
		q = quota if quota is not None else "unknown"
		note = "[red]ABUSABLE — any Domain User can join up to MAQ machines[/red]" \
		       if isinstance(q, int) and q > 0 else ""
		t.add_row(Text(domain or "?", style="green"),
		          Text(str(q), style="yellow"),
		          Text.from_markup(note))
	console.print(t)
	print_footer(len(rows))


# ───────────────────────── Kerberoastable (high-detail) ─────────────────────────

print_title("Kerberoastable users (SPN, enabled, not krbtgt) - sorted by admincount")
query = """MATCH (u:User{dq})
	WHERE u.hasspn = TRUE AND u.enabled = TRUE AND NOT u.name STARTS WITH "KRBTGT"
	RETURN u.name AS name, u.enabled AS enabled, u.owned AS owned,
	       u.pwdlastset AS pwdlast, u.admincount AS dac
	ORDER BY u.admincount DESC, u.name
	""".replace("{dq}", domain_query)
print_debug(query)
rows = safe_run(query)
if rows is None:
	pass
elif not rows:
	print_no()
else:
	t = make_table(("User", {}), ("State", {"no_wrap": True}),
	               ("PwdLastSet", {"style": "cyan"}), ("Tags", {}))
	for u in rows:
		name, enabled, owned, pwdlast, dac = u
		t.add_row(
			name_cell(name, enabled),
			state_cell(enabled),
			Text.from_markup(checktimestamp(pwdlast) if pwdlast else ""),
			tags(chip_if(dac, ADMIN), chip_if(owned, OWNED_SRC)),
		)
	console.print(t)
	print_footer(len(rows))


# ───────────────────────── Foothold edges ─────────────────────────

run_edges(
	"AdminTo - non-admin user with local admin on a computer",
	"""MATCH (admins{dq})-[:MemberOf*0..]->(g1:Group{dq})
		WHERE g1.objectid =~ "(?i).*S-1-5-.*-(512|516|518|519|520|544|548|549|551|553)"
		WITH COLLECT(admins) AS exclude
		MATCH p=(m:User{dq})-[r:AdminTo]->(c:Computer{dq})
		WHERE NOT m IN exclude
		RETURN m.name AS src, "AdminTo" AS edge, c.name AS dst,
		       m.owned AS sown, c.owned AS down
		ORDER BY m.name, c.name
		""".replace("{dq}", domain_query),
)

run_edges(
	"CanPSRemote - non-admin user with WinRM",
	"""MATCH (admins{dq})-[:MemberOf*0..]->(g1:Group{dq})
		WHERE g1.objectid =~ "(?i).*S-1-5-.*-(512|516|518|519|520|544|548|549|551|553)"
		WITH COLLECT(admins) AS exclude
		MATCH p=(m:User{dq})-[r:CanPSRemote]->(c:Computer{dq})
		WHERE NOT m IN exclude
		RETURN m.name AS src, "CanPSRemote" AS edge, c.name AS dst,
		       m.owned AS sown, c.owned AS down
		ORDER BY m.name, c.name
		""".replace("{dq}", domain_query),
)

run_edges(
	"CanRDP - non-admin user with RDP",
	"""MATCH (admins{dq})-[:MemberOf*0..]->(g1:Group{dq})
		WHERE g1.objectid =~ "(?i).*S-1-5-.*-(512|516|518|519|520|544|548|549|551|553)"
		WITH COLLECT(admins) AS exclude
		MATCH p=(m:User{dq})-[r:CanRDP]->(c:Computer{dq})
		WHERE NOT m IN exclude
		RETURN m.name AS src, "CanRDP" AS edge, c.name AS dst,
		       m.owned AS sown, c.owned AS down
		ORDER BY m.name, c.name
		""".replace("{dq}", domain_query),
)

run_edges(
	"SQLAdmin - principals with SQL admin on a SQL server",
	"""MATCH p=(m{dq})-[r:SQLAdmin]->(c:Computer{dq})
		RETURN m.name AS src, "SQLAdmin" AS edge, c.name AS dst,
		       m.owned AS sown, c.owned AS down
		ORDER BY m.name, c.name
		""".replace("{dq}", domain_query),
)

run_edges(
	"AllowedToDelegate edges (KCD targets)",
	"""MATCH p=(m{dq})-[r:AllowedToDelegate]->(n{dq})
		RETURN m.name AS src, "AllowedToDelegate" AS edge, n.name AS dst,
		       m.owned AS sown, n.owned AS down
		ORDER BY m.name, n.name
		""".replace("{dq}", domain_query),
)


# ───────────────────────── Heavy queries ─────────────────────────

if args.heavy:
	print_title("Relationships - which group can do what (all, heavy)")
	query = """MATCH (dagroup:Group{dq}) WHERE dagroup.objectid =~ "(?i).*S-1-5-.*-(4|9|15|498|512|516|517|518|519|520|521|526|527|544|548)"
		OR dagroup.objectid =~ "(?i).*S-1-5.*(-4|-9|-15)"
		OR dagroup.name =~ "EXCHANGE WINDOWS PERMISSIONS@.*"
		OR dagroup.name =~ "EXCHANGE ORGANIZATION ADMINISTRATORS@.*"
		OR dagroup.name =~ "EXCHANGE SERVERS@.*"
		OR dagroup.name =~ "EXCHANGE ENTERPRISE SERVERS@.*"
		OR dagroup.name =~ "EXCHANGE TRUSTED SUBSYSTEM@.*"
		OR dagroup.name =~ "ORGANIZATION MANAGEMENT@.*"
		OR dagroup.name =~ "DNSADMINS@.*"
		WITH COLLECT(dagroup) AS exclude

		MATCH (g:Group{dq})
			WHERE NOT g IN exclude
		MATCH (u{dq}) MATCH p=allShortestPaths((g)-[r]->(u))
			WHERE NOT g.name = u.name AND NONE(rel IN r WHERE type(rel)="MemberOf")
		UNWIND r AS rr
		RETURN DISTINCT g.name AS src, type(rr) AS edge, u.name AS dst,
		       u.admincount AS dac, g.owned AS sown, u.owned AS down, g.domain AS dom
		ORDER BY g.domain, g.name
		""".replace("{dq}", domain_query)
	print_debug(query)
	rows = safe_run(query)
	if rows is not None:
		if not rows:
			print_no()
		else:
			t = make_table(("Group", {"style": "green"}),
			               ("Edge", {"style": "magenta", "no_wrap": True}),
			               ("Target", {"style": "green"}),
			               ("Domain", {"style": "cyan"}),
			               ("Tags", {}))
			for u in rows:
				src, edge, dst, dac, sown, down, dom = u
				t.add_row(
					Text(src or "?", style="green"),
					Text(edge or "?", style="magenta"),
					Text(dst or "?", style="green"),
					Text(dom or "", style="cyan"),
					tags(chip_if(sown, OWNED_SRC), chip_if(dac, ADMIN), chip_if(down, OWNED_DST)),
				)
			console.print(t)
			print_footer(len(rows))

	print_title("Relationships - which (non-admin) users can do what (all, heavy)")
	query = """MATCH (admins{dq})-[r1:MemberOf*0..]->(g1:Group{dq})
		WHERE g1.objectid =~ "(?i).*S-1-5-.*-(512|516|518|519|520|544|548|549|551|553)"
		OR g1.name =~ "EXCHANGE WINDOWS PERMISSIONS@.*"
		OR g1.name =~ "EXCHANGE ORGANIZATION ADMINISTRATORS@.*"
		OR g1.name =~ "EXCHANGE SERVERS@.*"
		OR g1.name =~ "EXCHANGE ENTERPRISE SERVERS@.*"
		OR g1.name =~ "ORGANIZATION MANAGEMENT@.*"
		WITH COLLECT(admins) AS exclude
		MATCH (u1:User{dq})
		MATCH (u2{dq})
			WHERE NOT u1.name = u2.name AND NOT u1 IN exclude
		MATCH p=allShortestPaths((u1)-[r]->(u2))
			WHERE NONE(rel IN r WHERE type(rel)="MemberOf")
		UNWIND r AS rr
		RETURN DISTINCT u1.name AS src, type(rr) AS edge, u2.name AS dst,
		       u2.admincount AS dac, u1.owned AS sown, u2.owned AS down, u1.domain AS dom
		ORDER BY u1.domain, u1.name
		""".replace("{dq}", domain_query)
	print_debug(query)
	rows = safe_run(query)
	if rows is not None:
		if not rows:
			print_no()
		else:
			t = make_table(("User", {"style": "green"}),
			               ("Edge", {"style": "magenta", "no_wrap": True}),
			               ("Target", {"style": "green"}),
			               ("Domain", {"style": "cyan"}),
			               ("Tags", {}))
			for u in rows:
				src, edge, dst, dac, sown, down, dom = u
				t.add_row(
					Text(src or "?", style="green"),
					Text(edge or "?", style="magenta"),
					Text(dst or "?", style="green"),
					Text(dom or "", style="cyan"),
					tags(chip_if(sown, OWNED_SRC), chip_if(dac, ADMIN), chip_if(down, OWNED_DST)),
				)
			console.print(t)
			print_footer(len(rows))

	run_edges(
		"Shortest path: OWNED principals → Domain Admins",
		"""MATCH (o{dq}) WHERE o.owned = TRUE
			MATCH (g:Group{dq}) WHERE g.objectid =~ "(?i).*S-1-5-.*-512"
			MATCH p=shortestPath((o)-[*1..]->(g))
			RETURN o.name AS src, ("PATH(len=" + toString(length(p)) + ")") AS edge,
			       g.name AS dst, o.owned AS sown, false AS down
			ORDER BY length(p) ASC
			LIMIT 50
			""".replace("{dq}", domain_query),
	)

	run_edges(
		"Shortest path: OWNED principals → Domain object",
		"""MATCH (o{dq}) WHERE o.owned = TRUE
			MATCH (d:Domain{dq})
			MATCH p=shortestPath((o)-[*1..]->(d))
			RETURN o.name AS src, ("PATH(len=" + toString(length(p)) + ")") AS edge,
			       d.name AS dst, o.owned AS sown, false AS down
			ORDER BY length(p) ASC
			LIMIT 50
			""".replace("{dq}", domain_query),
	)

	run_edges(
		"Shortest path: Domain Users → Tier-0 (admincount=true)",
		"""MATCH (du:Group{dq}) WHERE du.objectid ENDS WITH "-513"
			MATCH (t{dq}) WHERE t.admincount = TRUE AND (t:User OR t:Computer)
			MATCH p=shortestPath((du)-[*1..6]->(t))
			RETURN du.name AS src, ("PATH(len=" + toString(length(p)) + ")") AS edge,
			       t.name AS dst, false AS sown, t.owned AS down, t.admincount AS dac
			ORDER BY length(p) ASC
			LIMIT 50
			""".replace("{dq}", domain_query),
	)

	run_edges(
		"Kerberoastable users with a path to Domain Admins",
		"""MATCH (u:User{dq}) WHERE u.hasspn = TRUE AND u.enabled = TRUE
			MATCH (g:Group{dq}) WHERE g.objectid =~ "(?i).*S-1-5-.*-512"
			MATCH p=shortestPath((u)-[*1..]->(g))
			RETURN u.name AS src, ("PATH(len=" + toString(length(p)) + ")") AS edge,
			       g.name AS dst, u.owned AS sown, false AS down
			ORDER BY length(p) ASC
			LIMIT 50
			""".replace("{dq}", domain_query),
	)


# ───────────────────────── Stats ─────────────────────────

print_title("Stats (all domains)")

ALL_USERS                = stats_return_count("MATCH p=(u:User) RETURN count(*)")
ALL_USERS_ENABLE         = stats_return_count("MATCH p=(u:User) WHERE u.enabled = TRUE RETURN count(*)")
ALL_USERS_DISABLE        = stats_return_count("MATCH p=(u:User) WHERE u.enabled = FALSE RETURN count(*)")
ALL_USERS_NOT_LOGGED     = stats_return_count("MATCH p=(u:User) WHERE u.lastlogon < (datetime().epochseconds - (180 * 86400)) and NOT u.lastlogon IN [-1.0, 0.0] and u.enabled = TRUE RETURN count(u)")
PWD_1Y                   = stats_return_count("MATCH (u:User) WHERE u.pwdlastset < (datetime().epochseconds - (1 * 365 * 86400)) and NOT u.pwdlastset IN [-1.0, 0.0] AND u.enabled = TRUE RETURN count(u)")
PWD_2Y                   = stats_return_count("MATCH (u:User) WHERE u.pwdlastset < (datetime().epochseconds - (2 * 365 * 86400)) and NOT u.pwdlastset IN [-1.0, 0.0] AND u.enabled = TRUE RETURN count(u)")
PWD_5Y                   = stats_return_count("MATCH (u:User) WHERE u.pwdlastset < (datetime().epochseconds - (5 * 365 * 86400)) and NOT u.pwdlastset IN [-1.0, 0.0] AND u.enabled = TRUE RETURN count(u)")
PWD_10Y                  = stats_return_count("MATCH (u:User) WHERE u.pwdlastset < (datetime().epochseconds - (10 * 365 * 86400)) and NOT u.pwdlastset IN [-1.0, 0.0] AND u.enabled = TRUE RETURN count(u)")
ALL_USERS_SPN            = stats_return_count("MATCH p=(u:User) WHERE u.hasspn = TRUE RETURN count(*)")
ALL_USERS_ASREP          = stats_return_count("MATCH p=(u:User) WHERE u.dontreqpreauth = TRUE RETURN count(*)")
ALL_USERS_DOM_ADM        = stats_return_count("""MATCH p=(n:Group)<-[:MemberOf*1..]-(m) WHERE n.objectid =~ ".*(?i)S-1-5-.*-(512|544)"  AND m:User RETURN count(DISTINCT m)""")
ALL_COMPUTERS            = stats_return_count("MATCH p=(u:Computer) RETURN count(*)")
LAPS_COMPUTERS           = stats_return_count("MATCH (u:Computer {haslaps:true}) RETURN count(*)")


def pct(n, d):
	if not d: return "—"
	return "{:.2f} %".format(n * 100 / d)


def severity_for(label, p):
	if p == "—": return ""
	val = float(p.split(" ")[0])
	if "Password not changed > 10" in label and val > 0: return "[bold red]critical[/bold red]"
	if "Password not changed > 5"  in label and val > 5: return "[red]high[/red]"
	if "Password not changed > 2"  in label and val > 10: return "[yellow]medium[/yellow]"
	if "Not logged"                 in label and val > 30: return "[yellow]medium[/yellow]"
	if "SPN" in label                       and val > 5: return "[yellow]medium[/yellow]"
	if "AS REP" in label                    and val > 1: return "[red]high[/red]"
	if "domain admins" in label             and val > 1: return "[red]high[/red]"
	if "LAPS" in label                      and val < 80: return "[yellow]medium[/yellow]"
	return ""


stats_rows = [
	("All users",                                "—",                              ALL_USERS),
	("All users (enabled)",                      pct(ALL_USERS_ENABLE, ALL_USERS), ALL_USERS_ENABLE),
	("All users (disabled)",                     pct(ALL_USERS_DISABLE, ALL_USERS), ALL_USERS_DISABLE),
	("Users with 'domain admins' rights",        pct(ALL_USERS_DOM_ADM, ALL_USERS_ENABLE), ALL_USERS_DOM_ADM),
	("Not logged (all) since 6 months",          pct(ALL_USERS_NOT_LOGGED, ALL_USERS), ALL_USERS_NOT_LOGGED),
	("Not logged (enabled) since 6 months",      pct(ALL_USERS_NOT_LOGGED, ALL_USERS_ENABLE), ALL_USERS_NOT_LOGGED),
	("Password not changed > 1y (enabled)",      pct(PWD_1Y, ALL_USERS_ENABLE), PWD_1Y),
	("Password not changed > 2y (enabled)",      pct(PWD_2Y, ALL_USERS_ENABLE), PWD_2Y),
	("Password not changed > 5y (enabled)",      pct(PWD_5Y, ALL_USERS_ENABLE), PWD_5Y),
	("Password not changed > 10y (enabled)",     pct(PWD_10Y, ALL_USERS_ENABLE), PWD_10Y),
	("Users with SPN",                           pct(ALL_USERS_SPN, ALL_USERS_ENABLE), ALL_USERS_SPN),
	("Users with AS REP ROAST",                  pct(ALL_USERS_ASREP, ALL_USERS_ENABLE), ALL_USERS_ASREP),
	("All Computers",                            "—",                              ALL_COMPUTERS),
	("LAPS Computers",                           pct(LAPS_COMPUTERS, ALL_COMPUTERS), LAPS_COMPUTERS),
]

t = make_table(
	("Description", {}),
	("Percentage", {"style": "yellow", "justify": "right"}),
	("Total", {"style": "cyan", "justify": "right"}),
	("Severity", {}),
)
for label, p, total in stats_rows:
	sev = severity_for(label, p)
	t.add_row(Text(label), Text(p, style="yellow"), Text(str(total), style="cyan"), Text.from_markup(sev))
console.print(t)
print_footer(len(stats_rows))


# ───────────────────────── Final summary ─────────────────────────

def print_summary():
	if not FINDINGS:
		return
	by_cat = {}
	for _idx, cat, color, n in FINDINGS:
		entry = by_cat.setdefault(cat, {"color": color, "sections": 0, "hits": 0, "total": 0})
		entry["sections"] += 1
		entry["total"] += n
		if n > 0:
			entry["hits"] += 1

	console.print()
	console.print()
	console.rule("[bold bright_blue]EXECUTIVE SUMMARY[/bold bright_blue]", style="bright_blue")
	console.print()

	t = Table(
		box=box.HEAVY_HEAD,
		header_style="bold bright_white",
		border_style="bright_blue",
		show_edge=True,
		pad_edge=False,
		expand=False,
		padding=(0, 2),
	)
	t.add_column("Category", style="bold")
	t.add_column("Sections", justify="right", style="dim")
	t.add_column("Non-empty", justify="right")
	t.add_column("Total entries", justify="right")
	t.add_column("Status")

	order = ["TIER-0", "KERBEROS", "DELEGATION", "ADCS", "RELAY", "ACL ABUSE",
	         "GPO", "CREDENTIALS", "LATERAL", "TRUSTS", "MISC", "HEAVY",
	         "RECON", "ENUM", "STATS"]
	for cat in order:
		if cat not in by_cat:
			continue
		d = by_cat.pop(cat)
		color = d["color"]
		status = "[red]● HIGH RISK[/red]" if d["hits"] and cat in ("TIER-0", "RELAY", "ADCS") \
		    else "[yellow]● review[/yellow]" if d["hits"] else "[green]● clean[/green]"
		t.add_row(
			f"[{color}]{cat}[/{color}]",
			str(d["sections"]),
			f"[bold {color}]{d['hits']}[/bold {color}]",
			f"[bold {color}]{d['total']}[/bold {color}]",
			Text.from_markup(status),
		)
	for cat, d in by_cat.items():
		color = d["color"]
		status = "[yellow]● review[/yellow]" if d["hits"] else "[green]● clean[/green]"
		t.add_row(f"[{color}]{cat}[/{color}]", str(d["sections"]),
		          f"[bold {color}]{d['hits']}[/bold {color}]",
		          f"[bold {color}]{d['total']}[/bold {color}]",
		          Text.from_markup(status))

	console.print(t)

	total_sections = len(FINDINGS)
	total_hits = sum(1 for *_, n in FINDINGS if n > 0)
	total_entries = sum(n for *_, n in FINDINGS)
	end_ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

	console.print()
	console.print(Panel(
		Text.from_markup(
			f"[dim]sections run[/dim] [bold bright_white]{total_sections}[/bold bright_white]"
			f"   [dim]·[/dim]   [dim]non-empty[/dim] [bold yellow]{total_hits}[/bold yellow]"
			f"   [dim]·[/dim]   [dim]total entries[/dim] [bold cyan]{total_entries}[/bold cyan]"
			f"   [dim]·[/dim]   [dim]finished[/dim] [white]{end_ts}[/white]"
		),
		box=box.HEAVY,
		border_style="bright_blue",
		padding=(1, 2),
		expand=False,
	))
	console.print()


print_summary()
