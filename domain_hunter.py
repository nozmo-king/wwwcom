#!/usr/bin/env python3
"""
domain_hunter.py — ornate CLI/TUI to hunt short .com domains

Features
- Pattern-based candidate generation (LLL, LLLL, CVCV, VCVC, custom masks).
- Async RDAP checks against Verisign .com RDAP to infer available/registered/dormant/expiring-soon.
- Color-coded TUI with keyboard controls, watchlist export, and filters.
"""

from __future__ import annotations
import asyncio, random, os, webbrowser
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import List, Tuple, Optional, Iterable

import httpx, anyio
from textual.app import App, ComposeResult
from textual.widgets import Header, Footer, Input, Button, Label, DataTable, Static
from textual.binding import Binding
from textual.containers import Horizontal
from rich.text import Text
from rich.panel import Panel
from rich.table import Table

# constants
RDAP_BASE = "https://rdap.verisign.com/com/v1/domain"
DEFAULT_CONCURRENCY = 10
EXPIRING_SOON_DAYS = 30

VOWELS = "aeiou"
CONSONANTS = "".join([c for c in "abcdefghijklmnopqrstuvwxyz" if c not in VOWELS])
LETTERS = "abcdefghijklmnopqrstuvwxyz"
DIGITS = "0123456789"
DORMANT_TOKENS = {"clientHold","serverHold","inactive","redemptionPeriod","pendingDelete"}

# ---------------------------- data model ----------------------------
@dataclass
class DomainResult:
    domain: str
    status: str  # available | registered | dormant | expiring_soon | unknown | error
    registrar: Optional[str] = None
    expires: Optional[datetime] = None
    updated: Optional[datetime] = None
    statuses: Tuple[str, ...] = ()
    message: Optional[str] = None

    def status_display(self) -> Tuple[str,str]:
        mapping = {
            "available": ("available","green"),
            "registered": ("registered","red"),
            "dormant": ("dormant","magenta"),
            "expiring_soon": ("expiring soon","yellow"),
            "unknown": ("unknown","grey50"),
            "error": ("error","bright_red"),
        }
        return mapping.get(self.status,("unknown","grey50"))

# ---------------------------- helpers ----------------------------
def now_utc(): return datetime.now(tz=timezone.utc)

def parse_rdap_result(domain:str,status:int,payload:Optional[dict])->DomainResult:
    if status==404: return DomainResult(domain=domain,status="available")
    if status!=200 or not isinstance(payload,dict):
        return DomainResult(domain=domain,status="unknown",message=f"status={status}")
    registrar=None
    for ent in payload.get("entities",[]):
        if "registrar" in (ent.get("roles") or []):
            vcard=ent.get("vcardArray")
            if isinstance(vcard,list) and len(vcard)==2:
                for item in vcard[1]:
                    if item and item[0]=="fn":
                        registrar=str(item[3]);break
    exp=None;updated=None
    for ev in payload.get("events",[]):
        if ev.get("eventAction")=="expiration":
            try: exp=datetime.fromisoformat(ev["eventDate"].replace("Z","+00:00"))
            except: pass
        if ev.get("eventAction") in ("last changed","last update of RDAP database"):
            try: updated=datetime.fromisoformat(ev["eventDate"].replace("Z","+00:00"))
            except: pass
    statuses=tuple(payload.get("status",[]) or [])
    label="registered"
    if any(tok in statuses for tok in DORMANT_TOKENS): label="dormant"
    elif exp and exp-now_utc()<=timedelta(days=EXPIRING_SOON_DAYS): label="expiring_soon"
    return DomainResult(domain, label, registrar, exp, updated, statuses)

async def check_domain_rdap(client,domain:str)->DomainResult:
    try:
        resp=await client.get(f"{RDAP_BASE}/{domain}",timeout=10)
        if resp.status_code==404: return parse_rdap_result(domain,404,None)
        if resp.status_code==200: return parse_rdap_result(domain,200,resp.json())
        return parse_rdap_result(domain,resp.status_code,None)
    except Exception as e: return DomainResult(domain,"error",message=str(e))

def normalize_pattern(pat:str)->str:
    p=pat.strip().lower()
    if not p.endswith(".com"): p+=".com"
    return p

def expand_mask(mask:str)->Iterable[str]:
    tokens=[]
    for ch in mask:
        u=ch.upper()
        if u in ("L","?"): tokens.append(LETTERS)
        elif u=="V": tokens.append(VOWELS)
        elif u=="C": tokens.append(CONSONANTS)
        elif u in ("D","#"): tokens.append(DIGITS)
        elif ch in LETTERS+DIGITS: tokens.append(ch)
        else: raise ValueError(f"bad char {ch}")
    def rec(i,prefix):
        if i==len(tokens): yield prefix;return
        for ch in tokens[i]: yield from rec(i+1,prefix+ch)
    return rec(0,"")

def generate_candidates(pattern:str,limit:int=500)->List[str]:
    p=normalize_pattern(pattern)
    label=p[:-4]
    if not label: label="lll"
    cands=list(expand_mask(label))
    random.shuffle(cands)
    return [f"{x}.com" for x in cands[:limit]]

# ---------------------------- tui ----------------------------
ASCII_BANNER=r"""
 .--..--..--..--..--..--..--..--..--..--..--..--..--..--..--..--..--. 
/ .. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \
\ \/\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ \/ /
 \/ /`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'\/ / 
 / /\                                                            / /\ 
/ /\ \  __        ____        ____        ______ ___  __  __    / /\ \
\ \/ /  \ \      / /\ \      / /\ \      / / ___/ _ \|  \/  |   \ \/ /
 \/ /    \ \ /\ / /  \ \ /\ / /  \ \ /\ / / |  | | | | |\/| |    \/ / 
 / /\     \ V  V /    \ V  V /    \ V  V /| |__| |_| | |  | |    / /\ 
/ /\ \     \_/\_/      \_/\_/      \_/\_/  \____\___/|_|  |_|   / /\ \
\ \/ /                                                          \ \/ /
 \/ /                                                            \/ / 
 / /\.--..--..--..--..--..--..--..--..--..--..--..--..--..--..--./ /\ 
/ /\ \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \/\ \
\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `' /
 `--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--' 
"""

class HelpCard(Static):
    def render(self):
        t=Table.grid(padding=1)
        t.add_row("[b]enter[/b]","scan","[b]q[/b]","quit","[b]r[/b]","rescan","[b]w[/b]","watchlist")
        t.add_row("[b]s[/b]","toggle filter","[b]pattern[/b]","LLL, LLLL, CVCV, ???","[b]o[/b]","open domain")
        return Panel(t,title="keys • legend",border_style="blue")

def styled_status_cell(res: DomainResult):
    label,color = res.status_display()
    return Text(label, style=color)

def styled_domain_cell(res: DomainResult):
    # make domain bold + inherit status color
    _,color = res.status_display()
    return Text(res.domain, style=f"bold {color}")

class DomainHunter(App):
    BINDINGS=[Binding("q","quit","Quit"),Binding("r","rescan","Rescan"),
              Binding("w","watchlist","Save"),Binding("o","open","Open"),
              Binding("s","toggle_filter","Filter")]
    def compose(self)->ComposeResult:
        yield Header()
        yield Static(Text(ASCII_BANNER,justify="center"))
        bar=Horizontal(Label("pattern:"),Input("lll.com",id="pattern"),
                       Label("limit:"),Input("400",id="limit"),Button("scan",id="scan"))
        yield bar;yield HelpCard()
        self.table=DataTable();self.table.add_columns("domain","status","expires","registrar","flags")
        yield self.table;yield Footer()
    async def on_mount(self): await self.scan()
    async def action_rescan(self): await self.scan()
    async def action_toggle_filter(self):
        order=[None,"available","dormant","expiring_soon"]
        self.show_only=order[(order.index(getattr(self,"show_only",None))+1)%len(order)]
        await self.refresh_table()
    async def refresh_table(self):
        self.table.clear()
        for r in self.filtered(self.last_results):
            exp = r.expires.strftime("%Y-%m-%d") if r.expires else "-"
            reg = r.registrar or "-"
            flags = ",".join(r.statuses) if r.statuses else "-"
            self.table.add_row(
                styled_domain_cell(r),
                styled_status_cell(r),
                exp, reg, flags
            )
    def filtered(self,results): 
        return results if not getattr(self,"show_only",None) else [r for r in results if r.status==self.show_only]
    async def on_button_pressed(self,event): 
        if event.button.id=="scan": await self.scan()
    async def on_input_submitted(self,event):
        if event.input.id=="pattern": self.pattern=event.value;await self.scan()
        elif event.input.id=="limit":
            try: self.limit=max(1,min(2000,int(event.value or "400")))
            except: self.limit=400
    async def action_open(self):
        if self.table.cursor_row is not None:
            dom=self.table.get_row_at(self.table.cursor_row)[0]
            # the first cell is Text; get the plain string
            if isinstance(dom, Text): dom = dom.plain
            webbrowser.open(f"http://{dom}")
    async def action_watchlist(self):
        with open("watchlist.csv","w") as f:
            f.write("domain,status,expires,registrar\n")
            for r in self.filtered(self.last_results):
                if r.status in ("available","dormant","expiring_soon"):
                    exp=r.expires.strftime("%Y-%m-%d") if r.expires else ""
                    f.write(f"{r.domain},{r.status},{exp},{r.registrar or ''}\n")
    async def scan(self):
        pat=self.query_one("#pattern",Input).value.strip() or "lll.com"
        try:
            limit=int(self.query_one("#limit",Input).value.strip() or "400")
            limit=max(1,min(2000,limit))
        except: 
            limit=400
        cands=generate_candidates(pat,limit)
        self.table.clear()
        self.table.add_row(Text("scanning…", style="cyan"), "-", "-", "-", "-")
        results=[]
        async with httpx.AsyncClient() as client:
            sem=anyio.Semaphore(DEFAULT_CONCURRENCY)
            async def task(dom):
                async with sem:
                    await anyio.sleep(random.uniform(0.05,0.15))
                    return await check_domain_rdap(client,dom)
            results=await asyncio.gather(*[task(d) for d in cands])
        self.last_results=results
        await self.refresh_table()

if __name__=="__main__":
    try: DomainHunter().run()
    except KeyboardInterrupt: pass
