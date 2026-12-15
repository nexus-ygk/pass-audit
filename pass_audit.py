#!/usr/bin/env python3
"""
Pass Audit - defensive password auditing for YOUR OWN passwords.

    * check     - test one password against Have I Been Pwned (k-anonymity)
                  and analyse its strength
    * audit     - audit a password-manager CSV export for breached, weak
                  and reused passwords (passwords are never printed)
    * generate  - generate strong random passwords or diceware passphrases

Standard library only. Python 3.8+.

Author : w8eyzzz  (https://github.com/nexus-ygk)
License: MIT
"""

from __future__ import annotations

import argparse
import csv
import getpass
import hashlib
import json
import math
import os
import re
import secrets
import string
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field, asdict
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

__version__ = "1.1.0"
__author__ = "w8eyzzz"

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"
USER_AGENT = "pass-audit/{} (+https://github.com/nexus-ygk/pass-audit)".format(__version__)

OFFLINE_GUESSES_PER_SEC = 10_000_000_000      # fast offline attack, 10B/s
ONLINE_GUESSES_PER_SEC = 100 / 3600.0         # throttled online attack, 100/hr
MAX_GUESS_BITS = 1000.0                        # 2**1024 overflows a float


def guesses_for_bits(bits: float) -> float:
    """Average guesses needed (half the space), capped so huge values never overflow."""
    return max(2 ** min(bits, MAX_GUESS_BITS) / 2, 1.0)


# --------------------------------------------------------------------------- #
# Terminal colours
# --------------------------------------------------------------------------- #

class Color:
    """Minimal ANSI colouring that switches itself off when not wanted."""

    enabled = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None

    CODES = {
        "red": "31", "green": "32", "yellow": "33", "blue": "34",
        "magenta": "35", "cyan": "36", "bold": "1", "dim": "2",
    }

    @classmethod
    def paint(cls, text: str, *styles: str) -> str:
        if not cls.enabled or not styles:
            return text
        seq = ";".join(cls.CODES[s] for s in styles if s in cls.CODES)
        return "\033[{}m{}\033[0m".format(seq, text)


def c(text: object, *styles: str) -> str:
    return Color.paint(str(text), *styles)


SCORE_LABELS = ["Very weak", "Weak", "Fair", "Strong", "Very strong"]
SCORE_COLORS = ["red", "red", "yellow", "green", "green"]


def score_badge(score: int) -> str:
    return c("{}/4 {}".format(score, SCORE_LABELS[score]), SCORE_COLORS[score], "bold")


# --------------------------------------------------------------------------- #
# Embedded data
# --------------------------------------------------------------------------- #

# ~200 of the most common passwords seen in public breach corpora.
COMMON_PASSWORDS: Tuple[str, ...] = tuple("""
123456 password 123456789 12345678 12345 qwerty 1234567 111111 1234567890
123123 abc123 1234 password1 iloveyou 1q2w3e4r 000000 qwerty123 zaq12wsx
dragon sunshine princess letmein 654321 monkey 27653 1qaz2wsx 123321
qwertyuiop superman asdfghjkl trustno1 jordan23 welcome master hello
freedom whatever qazwsx 666666 121212 football baseball shadow michael
ashley bailey passw0rd charlie donald login admin solo starwars aa123456
access flower hottie loveme zaq1zaq1 batman 7777777 555555 lovely
888888 123qwe 987654321 mustang computer jennifer hunter soccer harley
ranger buster thomas tigger robert daniel hockey killer george andrew
joshua pepper ginger summer secret maggie jessica 696969 cheese amanda
nicole biteme matthew taylor yankees austin dallas pussy fuckyou
fuckme cowboy merlin silver orange richard samantha chelsea hammer
corvette martin heather jackson internet andrea abcdef 112233 1111 2000
11111111 131313 159753 asdfgh zxcvbn zxcvbnm asdf qwer 1q2w3e qwe123
q1w2e3r4 1qazxsw2 password123 password12 admin123 root toor test test123
guest changeme default p@ssw0rd p@ssword pass pass123 welcome1 welcome123
iloveyou1 princess1 sunshine1 football1 monkey1 dragon1 shadow1 master1
letmein1 abc12345 qwerty1 123abc 1234qwer pokemon minecraft starwars1
liverpool arsenal chelsea1 blink182 naruto banana purple jordan michelle
diamond tinkerbell hannah lauren victoria angel angels babygirl lovers
friends butterfly anthony justin family sweety secret1 hello123 google
apple samsung iphone facebook linkedin twitter whatever1 nothing azerty
000000000 999999 101010 147258369 789456123 159357 147258 asdf1234
qazwsxedc 1q2w3e4r5t zaq123 superman1 batman1 spiderman ninja mickey
""".split())

# Simple leetspeak normalisation map.
LEET_MAP = {
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
    "9": "g", "@": "a", "$": "s", "!": "i", "|": "l", "+": "t", "(": "c",
}

KEYBOARD_ROWS = (
    "`1234567890-=", "qwertyuiop[]\\", "asdfghjkl;'", "zxcvbnm,./",
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p",   # common diagonal walk
    "qazwsxedcrfvtgbyhnujmikolp",
    "!@#$%^&*()_+",
    "7894561230",                              # numeric keypad rows
    "741852963",
)

# EFF Short Wordlist #1 (1,296 words, CC BY 3.0 US, (c) Electronic Frontier
# Foundation, https://www.eff.org/dice). Used for passphrases and for spotting
# dictionary words inside passwords.
_WORDS_BLOB = """
    acid acorn acre acts afar affix aged agent agile aging agony ahead aide
    aids aim ajar alarm alias alibi alien alike alive aloe aloft aloha alone
    amend amino ample amuse angel anger angle ankle apple april apron aqua
    area arena argue arise armed armor army aroma array arson art ashen
    ashes atlas atom attic audio avert avoid awake award awoke axis bacon
    badge bagel baggy baked baker balmy banjo barge barn bash basil bask
    batch bath baton bats blade blank blast blaze bleak blend bless blimp
    blink bloat blob blog blot blunt blurt blush boast boat body boil bok
    bolt boned boney bonus bony book booth boots boss botch both boxer breed
    bribe brick bride brim bring brink brisk broad broil broke brook broom
    brush buck bud buggy bulge bulk bully bunch bunny bunt bush bust busy
    buzz cable cache cadet cage cake calm cameo canal candy cane canon cape
    card cargo carol carry carve case cash cause cedar chain chair chant
    chaos charm chase cheek cheer chef chess chest chew chief chili chill
    chip chomp chop chow chuck chump chunk churn chute cider cinch city
    civic civil clad claim clamp clap clash clasp class claw clay clean
    clear cleat cleft clerk click cling clink clip cloak clock clone cloth
    cloud clump coach coast coat cod coil coke cola cold colt coma come
    comic comma cone cope copy coral cork cost cot couch cough cover cozy
    craft cramp crane crank crate crave crawl crazy creme crepe crept crib
    cried crisp crook crop cross crowd crown crumb crush crust cub cult
    cupid cure curl curry curse curve curvy cushy cut cycle dab dad daily
    dairy daisy dance dandy darn dart dash data date dawn deaf deal dean
    debit debt debug decaf decal decay deck decor decoy deed delay denim
    dense dent depth derby desk dial diary dice dig dill dime dimly diner
    dingy disco dish disk ditch ditzy dizzy dock dodge doing doll dome donor
    donut dose dot dove down dowry doze drab drama drank draw dress dried
    drift drill drive drone droop drove drown drum dry duck duct dude dug
    duke duo dusk dust duty dwarf dwell eagle early earth easel east eaten
    eats ebay ebony ebook echo edge eel eject elbow elder elf elk elm elope
    elude elves email emit empty emu enter entry envoy equal erase error
    erupt essay etch evade even evict evil evoke exact exit fable faced fact
    fade fall false fancy fang fax feast feed femur fence fend ferry fetal
    fetch fever fiber fifth fifty film filth final finch fit five flag flaky
    flame flap flask fled flick fling flint flip flirt float flock flop
    floss flyer foam foe fog foil folic folk food fool found fox foyer frail
    frame fray fresh fried frill frisk from front frost froth frown froze
    fruit gag gains gala game gap gas gave gear gecko geek gem genre gift
    gig gills given giver glad glass glide gloss glove glow glue goal going
    golf gong good gooey goofy gore gown grab grain grant grape graph grasp
    grass grave gravy gray green greet grew grid grief grill grip grit groom
    grope growl grub grunt guide gulf gulp gummy guru gush gut guy habit
    half halo halt happy harm hash hasty hatch hate haven hazel hazy heap
    heat heave hedge hefty help herbs hers hub hug hula hull human humid
    hump hung hunk hunt hurry hurt hush hut ice icing icon icy igloo image
    ion iron islam issue item ivory ivy jab jam jaws jazz jeep jelly jet
    jiffy job jog jolly jolt jot joy judge juice juicy july jumbo jump junky
    juror jury keep keg kept kick kilt king kite kitty kiwi knee knelt koala
    kung ladle lady lair lake lance land lapel large lash lasso last latch
    late lazy left legal lemon lend lens lent level lever lid life lift
    lilac lily limb limes line lint lion lip list lived liver lunar lunch
    lung lurch lure lurk lying lyric mace maker malt mama mango manor many
    map march mardi marry mash match mate math moan mocha moist mold mom
    moody mop morse most motor motto mount mouse mousy mouth move movie
    mower mud mug mulch mule mull mumbo mummy mural muse music musky mute
    nacho nag nail name nanny nap navy near neat neon nerd nest net next
    niece ninth nutty oak oasis oat ocean oil old olive omen onion only ooze
    opal open opera opt otter ouch ounce outer oval oven owl ozone pace
    pagan pager palm panda panic pants panty paper park party pasta patch
    path patio payer pecan penny pep perch perky perm pest petal petri petty
    photo plank plant plaza plead plot plow pluck plug plus poach pod poem
    poet pogo point poise poker polar polio polka polo pond pony poppy pork
    poser pouch pound pout power prank press print prior prism prize probe
    prong proof props prude prune pry pug pull pulp pulse puma punch punk
    pupil puppy purr purse push putt quack quake query quiet quill quilt
    quit quota quote rabid race rack radar radio raft rage raid rail rake
    rally ramp ranch range rank rant rash raven reach react ream rebel recap
    relax relay relic remix repay repel reply rerun reset rhyme rice rich
    ride rigid rigor rinse riot ripen rise risk ritzy rival river roast robe
    robin rock rogue roman romp rope rover royal ruby rug ruin rule runny
    rush rust rut sadly sage said saint salad salon salsa salt same sandy
    santa satin sauna saved savor sax say scale scam scan scare scarf scary
    scoff scold scoop scoot scope score scorn scout scowl scrap scrub scuba
    scuff sect sedan self send sepia serve set seven shack shade shady shaft
    shaky sham shape share sharp shed sheep sheet shelf shell shine shiny
    ship shirt shock shop shore shout shove shown showy shred shrug shun
    shush shut shy sift silk silly silo sip siren sixth size skate skew skid
    skier skies skip skirt skit sky slab slack slain slam slang slash slate
    slaw sled sleek sleep sleet slept slice slick slimy sling slip slit slob
    slot slug slum slurp slush small smash smell smile smirk smog snack snap
    snare snarl sneak sneer sniff snore snort snout snowy snub snuff speak
    speed spend spent spew spied spill spiny spoil spoke spoof spool spoon
    sport spot spout spray spree spur squad squat squid stack staff stage
    stain stall stamp stand stank stark start stash state stays steam steep
    stem step stew stick sting stir stock stole stomp stony stood stool
    stoop stop storm stout stove straw stray strut stuck stud stuff stump
    stung stunt suds sugar sulk surf sushi swab swan swarm sway swear sweat
    sweep swell swept swim swing swipe swirl swoop swore syrup tacky taco
    tag take tall talon tamer tank taper taps tarot tart task taste tasty
    taunt thank thaw theft theme thigh thing think thong thorn those throb
    thud thumb thump thus tiara tidal tidy tiger tile tilt tint tiny trace
    track trade train trait trap trash tray treat tree trek trend trial
    tribe trick trio trout truce truck trump trunk try tug tulip tummy turf
    tusk tutor tutu tux tweak tweet twice twine twins twirl twist uncle
    uncut undo unify union unit untie upon upper urban used user usher utter
    value vapor vegan venue verse vest veto vice video view viral virus visa
    visor vixen vocal voice void volt voter vowel wad wafer wager wages
    wagon wake walk wand wasp watch water wavy wheat whiff whole whoop wick
    widen widow width wife wifi wilt wimp wind wing wink wipe wired wiry
    wise wish wispy wok wolf womb wool woozy word work worry wound woven
    wrath wreck wrist xerox yahoo yam yard year yeast yelp yield yo-yo yodel
    yoga yoyo yummy zebra zero zesty zippy zone zoom
"""
WORDLIST: Tuple[str, ...] = tuple(_WORDS_BLOB.split())


# --------------------------------------------------------------------------- #
# Have I Been Pwned - Pwned Passwords (k-anonymity range API)
# --------------------------------------------------------------------------- #

class NetworkDisabled(RuntimeError):
    """Raised when a lookup is attempted while --no-network is active."""


class PwnedLookupError(RuntimeError):
    """Raised when the Pwned Passwords API cannot be reached."""


def sha1_hex(password: str) -> str:
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def split_hash(password: str) -> Tuple[str, str]:
    """Return (prefix, suffix): only the 5-char prefix ever leaves the machine."""
    digest = sha1_hex(password)
    return digest[:5], digest[5:]


def parse_range_response(body: str) -> Dict[str, int]:
    """Parse 'SUFFIX:COUNT' lines. Padding entries (count 0) are dropped."""
    result: Dict[str, int] = {}
    for line in body.splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        suffix, _, count = line.partition(":")
        try:
            n = int(count.strip())
        except ValueError:
            continue
        if n > 0:
            result[suffix.strip().upper()] = n
    return result


class PwnedClient:
    """Tiny client for api.pwnedpasswords.com with a per-prefix cache."""

    def __init__(self, enabled: bool = True, timeout: float = 10.0) -> None:
        self.enabled = enabled
        self.timeout = timeout
        self._cache: Dict[str, Dict[str, int]] = {}
        self.requests_made = 0

    def fetch_range(self, prefix: str) -> Dict[str, int]:
        if not self.enabled:
            raise NetworkDisabled("network lookups disabled (--no-network)")
        prefix = prefix.upper()
        if not re.fullmatch(r"[0-9A-F]{5}", prefix):
            raise ValueError("prefix must be exactly 5 hex characters")
        if prefix in self._cache:
            return self._cache[prefix]
        req = urllib.request.Request(
            HIBP_RANGE_URL.format(prefix=prefix),
            headers={"Add-Padding": "true", "User-Agent": USER_AGENT},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = resp.read().decode("utf-8", errors="replace")
        except (urllib.error.URLError, OSError) as exc:
            raise PwnedLookupError("could not reach Pwned Passwords API: {}".format(exc)) from exc
        self.requests_made += 1
        parsed = parse_range_response(body)
        self._cache[prefix] = parsed
        return parsed

    def breach_count(self, password: str) -> int:
        prefix, suffix = split_hash(password)
        return self.fetch_range(prefix).get(suffix, 0)


# --------------------------------------------------------------------------- #
# Strength analysis
# --------------------------------------------------------------------------- #

@dataclass
class Match:
    kind: str
    start: int
    end: int           # exclusive
    token: str
    bits: float
    detail: str = ""

    @property
    def length(self) -> int:
        return self.end - self.start


@dataclass
class StrengthReport:
    length: int
    classes: List[str]
    pool_size: int
    naive_bits: float
    entropy_bits: float
    guesses: float
    offline_seconds: float
    online_seconds: float
    score: int
    patterns: List[Dict[str, object]] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    suggestions: List[str] = field(default_factory=list)

    @property
    def label(self) -> str:
        return SCORE_LABELS[self.score]


def char_classes(password: str) -> List[str]:
    classes = []
    if any(ch.islower() for ch in password):
        classes.append("lowercase")
    if any(ch.isupper() for ch in password):
        classes.append("uppercase")
    if any(ch.isdigit() for ch in password):
        classes.append("digits")
    if any(ch in string.punctuation or ch == " " for ch in password):
        classes.append("symbols")
    if any(ord(ch) > 127 for ch in password):
        classes.append("unicode")
    return classes


def pool_size(classes: Sequence[str]) -> int:
    sizes = {"lowercase": 26, "uppercase": 26, "digits": 10, "symbols": 33, "unicode": 100}
    return max(sum(sizes[k] for k in classes), 1)


def unleet(text: str) -> str:
    return "".join(LEET_MAP.get(ch, ch) for ch in text.lower())


def _case_bits(token: str) -> float:
    """Extra bits for capitalisation of an otherwise lowercase word."""
    if token.islower() or not any(ch.isalpha() for ch in token):
        return 0.0
    if token[:1].isupper() and token[1:].islower():
        return 1.0
    if token.isupper():
        return 1.0
    return 2.0


_COMMON_SET = {p.lower() for p in COMMON_PASSWORDS}
_COMMON_RANK = {p.lower(): i + 1 for i, p in enumerate(COMMON_PASSWORDS)}
_WORD_SET = set(WORDLIST)
_COMMON_WORDS = {p for p in _COMMON_SET if p.isalpha() and len(p) >= 4}


def find_dictionary(password: str) -> List[Match]:
    """Common passwords and dictionary words, plain or leetspeak, any case."""
    matches: List[Match] = []
    lower = password.lower()
    leet = unleet(password)
    n = len(password)
    common_bits = math.log2(len(COMMON_PASSWORDS))
    word_bits = math.log2(len(WORDLIST))
    for i in range(n):
        for j in range(i + 3, n + 1):
            tok = password[i:j]
            plain, de = lower[i:j], leet[i:j]
            is_leet = plain != de
            for candidate, leeted in ((plain, False), (de, True)):
                if leeted and not is_leet:
                    continue
                extra = _case_bits(tok) + (1.0 if leeted else 0.0)
                if candidate in _COMMON_SET and len(candidate) >= 4:
                    rank = _COMMON_RANK[candidate]
                    matches.append(Match(
                        "leet common password" if leeted else "common password",
                        i, j, tok, math.log2(rank + 1) + extra,
                        "'{}' is in the top common-password list".format(candidate)))
                elif candidate in _COMMON_WORDS:
                    matches.append(Match("leet common word" if leeted else "common word",
                                         i, j, tok, common_bits + extra))
                elif len(candidate) >= 3 and candidate in _WORD_SET:
                    matches.append(Match("leet dictionary word" if leeted else "dictionary word",
                                         i, j, tok, word_bits + extra))
    return matches


def find_keyboard_walks(password: str, min_len: int = 4) -> List[Match]:
    matches: List[Match] = []
    lower = password.lower()
    n = len(lower)
    for row in KEYBOARD_ROWS:
        for seq in (row, row[::-1]):
            for i in range(n):
                for j in range(n, i + min_len - 1, -1):
                    if lower[i:j] in seq:
                        tok = password[i:j]
                        bits = math.log2(len(KEYBOARD_ROWS) * 2 * len(row)) + math.log2(j - i)
                        matches.append(Match("keyboard walk", i, j, tok, bits + _case_bits(tok)))
                        break
    return matches


def find_sequences(password: str, min_len: int = 4) -> List[Match]:
    """Runs like abcd, 1234, 9876, zyxw (constant step of +/-1 or +/-2)."""
    matches: List[Match] = []
    n = len(password)
    i = 0
    while i < n - 1:
        step = ord(password[i + 1]) - ord(password[i])
        if step in (-2, -1, 1, 2):
            j = i + 1
            while j < n - 1 and ord(password[j + 1]) - ord(password[j]) == step:
                j += 1
            if j - i + 1 >= min_len:
                tok = password[i:j + 1]
                bits = math.log2(26 * 4) + math.log2(len(tok))
                matches.append(Match("sequence", i, j + 1, tok, bits))
                i = j
                continue
        i += 1
    return matches


def find_repeats(password: str) -> List[Match]:
    """aaaa, and repeated chunks such as abcabc / 123123."""
    matches: List[Match] = []
    for m in re.finditer(r"(.)\1{2,}", password):
        bits = math.log2(pool_size(char_classes(m.group(1)))) + math.log2(len(m.group(0)))
        matches.append(Match("repeated character", m.start(), m.end(), m.group(0), bits))
    for m in re.finditer(r"(.{2,}?)\1+", password):
        unit = m.group(1)
        if len(set(unit)) == 1:
            continue
        reps = len(m.group(0)) // len(unit)
        unit_bits = len(unit) * math.log2(pool_size(char_classes(unit)))
        matches.append(Match("repeated chunk", m.start(), m.end(), m.group(0),
                             unit_bits + math.log2(reps), "'{}' x{}".format(unit, reps)))
    return matches


def find_years(password: str) -> List[Match]:
    matches = []
    for m in re.finditer(r"(?<!\d)(19\d{2}|20[0-3]\d)(?!\d)", password):
        matches.append(Match("year", m.start(), m.end(), m.group(0), math.log2(140)))
    for m in re.finditer(r"(?<!\d)(0[1-9]|1[0-2])[/.-]?(0[1-9]|[12]\d|3[01])[/.-]?(19\d{2}|20[0-3]\d|\d{2})(?!\d)",
                         password):
        matches.append(Match("date", m.start(), m.end(), m.group(0), math.log2(366 * 140)))
    return matches


def select_matches(password: str, matches: List[Match], pool: int) -> List[Match]:
    """Choose the non-overlapping set of matches that minimises total bits.

    Dynamic programming over positions: each character is either brute-forced
    (log2(pool) bits) or covered by a pattern match (that match's bits).
    """
    per_char = math.log2(pool) if pool > 1 else 1.0
    n = len(password)
    by_end: Dict[int, List[Match]] = {}
    for m in matches:
        by_end.setdefault(m.end, []).append(m)
    best = [0.0] * (n + 1)
    back: List[Optional[Match]] = [None] * (n + 1)
    for i in range(1, n + 1):
        best[i] = best[i - 1] + per_char
        back[i] = None
        for m in by_end.get(i, ()):
            cost = best[m.start] + m.bits
            if cost < best[i] - 1e-9:
                best[i] = cost
                back[i] = m
    chosen: List[Match] = []
    i = n
    while i > 0:
        m = back[i]
        if m is None:
            i -= 1
        else:
            chosen.append(m)
            i = m.start
    return sorted(chosen, key=lambda m: m.start)


def human_time(seconds: float) -> str:
    if seconds < 1:
        return "instantly"
    units = [("century", 3155695200), ("year", 31556952), ("month", 2629746),
             ("day", 86400), ("hour", 3600), ("minute", 60), ("second", 1)]
    if seconds >= 3155695200 * 1000:
        return "longer than 1,000 centuries"
    for name, size in units:
        if seconds >= size:
            value = int(seconds // size)
            plural = "centuries" if name == "century" and value != 1 else name + ("s" if value != 1 else "")
            return "{:,} {}".format(value, plural)
    return "instantly"


def score_from_bits(bits: float) -> int:
    if bits < 28:
        return 0
    if bits < 40:
        return 1
    if bits < 60:
        return 2
    if bits < 75:
        return 3
    return 4


def find_user_inputs(password: str, user_inputs: Iterable[str]) -> List[Match]:
    """Spots the site name, username or other personal words inside the password.

    These are the first things an attacker targeting *you* tries, so they cost
    almost nothing (like zxcvbn's user_inputs).
    """
    words = sorted({w.lower() for w in user_inputs if w and len(w) >= 3}, key=len, reverse=True)
    if not words:
        return []
    matches: List[Match] = []
    lower, leet = password.lower(), unleet(password)
    bits = math.log2(len(words) + 1) + 1.0
    for word in words:
        for haystack, leeted in ((lower, False), (leet, True)):
            start = haystack.find(word)
            while start != -1:
                tok = password[start:start + len(word)]
                matches.append(Match("leet personal info" if leeted else "personal info",
                                     start, start + len(word), tok,
                                     bits + _case_bits(tok) + (1.0 if leeted else 0.0)))
                start = haystack.find(word, start + 1)
    return matches


_SPLIT_INPUT_RE = re.compile(r"[^0-9a-z]+")


def context_words(*values: str) -> List[str]:
    """Break site names, URLs and usernames into words worth checking for."""
    stop = {"www", "com", "net", "org", "http", "https", "login", "mail", "app",
            "demo", "the", "and", "example", "account", "user"}
    words: List[str] = []
    for value in values:
        text = (value or "").lower()
        if "@" in text:
            text = text.split("@", 1)[0]          # email -> local part
        for part in _SPLIT_INPUT_RE.split(text):
            if len(part) >= 3 and part not in stop and not part.isdigit():
                words.append(part)
    return words


def analyze(password: str, user_inputs: Iterable[str] = ()) -> StrengthReport:
    """Estimate password strength. Purely local, nothing is sent anywhere.

    ``user_inputs`` are personal words (site name, username) that make a
    password easy to guess for someone targeting you.
    """
    if not password:
        return StrengthReport(0, [], 1, 0.0, 0.0, 1.0, 0.0, 0.0, 0,
                              warnings=["Empty password."],
                              suggestions=["Use a long, random passphrase."])

    classes = char_classes(password)
    pool = pool_size(classes)
    naive_bits = len(password) * math.log2(pool)
    warnings: List[str] = []
    suggestions: List[str] = []

    whole_lower = password.lower()
    whole_leet = unleet(password)
    if whole_lower in _COMMON_SET or whole_leet in _COMMON_SET:
        key = whole_lower if whole_lower in _COMMON_SET else whole_leet
        rank = _COMMON_RANK[key]
        bits = math.log2(rank + 1) + (1.0 if key != whole_lower else 0.0) + _case_bits(password)
        warnings.append("This is one of the ~200 most common passwords{}.".format(
            " (leetspeak does not help)" if key != whole_lower else ""))
        suggestions.append("Never use it anywhere. Generate a random passphrase instead.")
        guesses = guesses_for_bits(bits)
        return StrengthReport(
            len(password), classes, pool, round(naive_bits, 1), round(bits, 1), guesses,
            guesses / OFFLINE_GUESSES_PER_SEC, guesses / ONLINE_GUESSES_PER_SEC, 0,
            patterns=[{"kind": "common password", "token": "<whole password>", "bits": round(bits, 1)}],
            warnings=warnings, suggestions=suggestions)

    found: List[Match] = []
    found += find_user_inputs(password, user_inputs)
    found += find_dictionary(password)
    found += find_keyboard_walks(password)
    found += find_sequences(password)
    found += find_repeats(password)
    found += find_years(password)
    chosen = select_matches(password, found, pool)

    per_char = math.log2(pool)
    covered = set()
    for m in chosen:
        covered.update(range(m.start, m.end))
    # Brute-force cost for uncovered characters; a separator symbol reused
    # between words (word-word-word) only costs ~1 bit after its first use.
    seen_seps = set()
    leftover_bits = 0.0
    for idx, ch in enumerate(password):
        if idx in covered:
            continue
        if (not ch.isalnum()) and ch in seen_seps:
            leftover_bits += 1.0
        else:
            leftover_bits += per_char
            if not ch.isalnum():
                seen_seps.add(ch)
    bits = sum(m.bits for m in chosen) + leftover_bits
    if len(chosen) > 1:
        bits += math.log2(len(chosen))       # attacker must also guess the order/structure
    bits = min(bits, naive_bits)
    guesses = guesses_for_bits(bits)

    kinds = {m.kind for m in chosen}
    if any("personal" in k for k in kinds):
        warnings.append("Contains the site name, your username or other personal info.")
    if any("common" in k for k in kinds):
        warnings.append("Contains a very common password or word.")
    if any("leet" in k for k in kinds):
        warnings.append("Leetspeak substitutions (p@ssw0rd) are well known to attackers.")
    if "keyboard walk" in kinds:
        warnings.append("Contains a keyboard pattern (e.g. qwerty, asdf, 1qaz).")
    if "sequence" in kinds:
        warnings.append("Contains a sequence like abcd or 1234.")
    if kinds & {"repeated character", "repeated chunk"}:
        warnings.append("Contains repeated characters or chunks.")
    if kinds & {"year", "date"}:
        warnings.append("Contains a year or date - often a birthday or anniversary.")

    score = score_from_bits(bits)
    if len(password) < 8:
        score = min(score, 1)
        warnings.append("Shorter than 8 characters.")
    elif len(password) < 12:
        score = min(score, 3)

    word_matches = [m for m in chosen if "word" in m.kind]
    if score <= 2:
        if len(password) < 14:
            suggestions.append("Make it longer: 14+ random characters or 5+ random words.")
        if len(classes) < 3 and not word_matches:
            suggestions.append("Mix upper/lower case, digits and symbols.")
        if chosen:
            suggestions.append("Avoid predictable patterns, names, years and common words.")
        suggestions.append("Try:  pass_audit.py generate --passphrase")
    elif score == 3:
        suggestions.append("Good. A few more random characters or words would make it excellent.")
    suggestions.append("Use a unique password for every site, stored in a password manager.")

    return StrengthReport(
        length=len(password), classes=classes, pool_size=pool,
        naive_bits=round(naive_bits, 1), entropy_bits=round(bits, 1), guesses=guesses,
        offline_seconds=guesses / OFFLINE_GUESSES_PER_SEC,
        online_seconds=guesses / ONLINE_GUESSES_PER_SEC, score=score,
        patterns=[{"kind": m.kind, "token": m.token, "bits": round(m.bits, 1)} for m in chosen],
        warnings=warnings, suggestions=suggestions)


# --------------------------------------------------------------------------- #
# Generators
# --------------------------------------------------------------------------- #

SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/~"
AMBIGUOUS = set("Il1O0o|`'\"")


def generate_password(length: int = 20, symbols: bool = True, avoid_ambiguous: bool = False) -> str:
    """Cryptographically random password containing every enabled class."""
    groups = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if symbols:
        groups.append(SYMBOLS)
    if avoid_ambiguous:
        groups = ["".join(ch for ch in g if ch not in AMBIGUOUS) for g in groups]
    if length < len(groups):
        raise ValueError("length must be at least {}".format(len(groups)))
    alphabet = "".join(groups)
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(ch in g for ch in pw) for g in groups):
            return pw


def generate_passphrase(words: int = 7, separator: str = "-", capitalize: bool = False,
                        add_number: bool = False, wordlist: Sequence[str] = WORDLIST) -> str:
    if words < 1:
        raise ValueError("words must be >= 1")
    chosen = [secrets.choice(wordlist) for _ in range(words)]
    if capitalize:
        chosen = [w.capitalize() for w in chosen]
    if add_number:
        chosen.append(str(secrets.randbelow(100)))
    return separator.join(chosen)


def password_entropy(length: int, symbols: bool = True, avoid_ambiguous: bool = False) -> float:
    groups = [string.ascii_lowercase, string.ascii_uppercase, string.digits] + ([SYMBOLS] if symbols else [])
    size = sum(len([ch for ch in g if not (avoid_ambiguous and ch in AMBIGUOUS)]) for g in groups)
    return length * math.log2(size)


def passphrase_entropy(words: int, add_number: bool = False, wordlist_size: int = len(WORDLIST)) -> float:
    return words * math.log2(wordlist_size) + (math.log2(100) if add_number else 0.0)


# --------------------------------------------------------------------------- #
# Password-manager CSV audit
# --------------------------------------------------------------------------- #

FIELD_CANDIDATES = {
    "password": ("login_password", "password", "pass"),
    "name": ("name", "title", "site", "account"),
    "url": ("login_uri", "url", "website", "login_url", "urls", "origin"),
    "username": ("login_username", "username", "user", "login", "email", "user name"),
}


def detect_format(headers: Sequence[str]) -> Tuple[str, Dict[str, Optional[str]]]:
    """Map logical fields to CSV columns and guess which manager made the export."""
    norm = {h.strip().lower(): h for h in headers if h is not None}
    mapping: Dict[str, Optional[str]] = {}
    for logical, options in FIELD_CANDIDATES.items():
        mapping[logical] = next((norm[o] for o in options if o in norm), None)
    if mapping["password"] is None:
        raise ValueError("could not find a password column in CSV headers: {}".format(list(headers)))

    keys = set(norm)
    if "login_password" in keys or "login_uri" in keys:
        fmt = "Bitwarden"
    elif "httprealm" in keys or "formactionorigin" in keys or "timepasswordchanged" in keys:
        fmt = "Firefox"
    elif "group" in keys and "title" in keys:
        fmt = "KeePass/KeePassXC"
    elif "vault" in keys and ("createtime" in keys or "modifytime" in keys):
        fmt = "Proton Pass"
    elif "grouping" in keys or "extra" in keys:
        fmt = "LastPass"
    elif "title" in keys or "otpauth" in keys or "archived" in keys:
        fmt = "1Password"
    elif {"name", "url", "username", "password"} <= keys:
        fmt = "Chrome/Brave"
    else:
        fmt = "Generic"
    return fmt, mapping


@dataclass
class AuditEntry:
    row: int
    site: str
    username: str
    score: int
    strength: str
    breach_count: Optional[int]
    reused_count: int
    issues: List[str]
    similar_count: int = 0
    risk: int = 0


def _site_label(name: str, url: str) -> str:
    if name:
        return name
    if url:
        host = re.sub(r"^[a-z][a-z0-9+.-]*://", "", url.strip(), flags=re.I)
        host = re.split(r"[/?#]", host, maxsplit=1)[0]
        # Never show "user:password@" credentials embedded in a URL.
        host = host.rsplit("@", 1)[-1]
        return host or "(unnamed)"
    return "(unnamed)"


def similarity_key(password: str) -> Optional[str]:
    """Digest of the password's "core": lowercase, de-leeted, letters only.

    Summer2024! and summer2025 share a core, so changing only the digits or
    symbols is flagged as a near-reuse. Returns None when the core is too
    short to say anything useful.
    """
    # Trailing/leading digits and symbols ("2024!") are what people bump when
    # forced to change a password; leetspeak inside the word is undone.
    trimmed = re.sub(r"^[^A-Za-z]+|[^A-Za-z]+$", "", password)
    core = re.sub(r"[^a-z]", "", unleet(trimmed))
    if len(core) < 4:
        return None
    return hashlib.sha256(("similar:" + core).encode("utf-8")).hexdigest()


def risk_score(breaches: Optional[int], reused: int, similar: int, score: int,
               personal: bool) -> int:
    """0-100: how urgently this entry should be changed (higher = sooner)."""
    risk = 0
    if breaches:
        risk += 50 + min(20, int(math.log10(breaches + 1) * 3))
    if reused > 1:
        risk += 15 + min(5, reused - 1)
    elif similar > 1:
        risk += 8
    risk += (4 - score) * 3
    if personal:
        risk += 5
    return min(risk, 100)


def audit_csv(path: str, client: Optional[PwnedClient] = None,
              weak_threshold: int = 2, progress: bool = False,
              sort: str = "row") -> Dict[str, object]:
    """Audit a password-manager CSV export. Returns a dict with NO passwords in it."""
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames:
            raise ValueError("CSV file has no header row")
        fmt, cols = detect_format(reader.fieldnames)
        rows: List[Tuple[int, str, str, str, List[str]]] = []
        for i, rec in enumerate(reader, start=2):
            pw = (rec.get(cols["password"]) or "") if cols["password"] else ""
            if not pw:
                continue  # secure notes, cards, identities, etc.
            name = (rec.get(cols["name"]) or "").strip() if cols["name"] else ""
            url = (rec.get(cols["url"]) or "").strip() if cols["url"] else ""
            user = (rec.get(cols["username"]) or "").strip() if cols["username"] else ""
            site = _site_label(name, url)
            rows.append((i, site, user, pw, context_words(name, site, user)))

    # Reuse detection via in-memory digests (passwords are never stored elsewhere).
    digest_counts: Dict[str, int] = {}
    similar_members: Dict[str, set] = {}
    for _, _, _, pw, _ in rows:
        d = hashlib.sha256(pw.encode("utf-8")).hexdigest()
        digest_counts[d] = digest_counts.get(d, 0) + 1
        key = similarity_key(pw)
        if key:
            similar_members.setdefault(key, set()).add(d)

    breach_cache: Dict[str, Optional[int]] = {}
    network_note = None
    unique = {}
    for _, _, _, pw, _ in rows:
        unique.setdefault(hashlib.sha256(pw.encode("utf-8")).hexdigest(), pw)
    if client is not None and client.enabled:
        total = len(unique)
        for n, (d, pw) in enumerate(unique.items(), start=1):
            if progress:
                sys.stderr.write("\r  checking Have I Been Pwned... {}/{}".format(n, total))
                sys.stderr.flush()
            try:
                breach_cache[d] = client.breach_count(pw)
            except PwnedLookupError as exc:
                breach_cache[d] = None
                network_note = str(exc)
        if progress and total:
            sys.stderr.write("\n")
    else:
        network_note = "breach check skipped (--no-network)"

    unique.clear()

    entries: List[AuditEntry] = []
    for row, site, user, pw, context in rows:
        d = hashlib.sha256(pw.encode("utf-8")).hexdigest()
        rep = analyze(pw, context)        # per row: the site/username differ
        breaches = breach_cache.get(d)
        reused = digest_counts[d]
        key = similarity_key(pw)
        # Other *different* passwords sharing this core (exact copies count as reuse).
        similar_group = similar_members.get(key, set()) if key else set()
        similar = sum(digest_counts[o] for o in similar_group) if len(similar_group) > 1 else 0
        personal = any("personal" in str(p["kind"]) for p in rep.patterns)
        issues = []
        if breaches:
            issues.append("breached")
        if rep.score <= weak_threshold:
            issues.append("weak")
        if reused > 1:
            issues.append("reused")
        if similar > 1:
            issues.append("similar")
        if personal:
            issues.append("personal")
        entries.append(AuditEntry(row, site, user, rep.score, rep.label, breaches, reused, issues,
                                  similar, risk_score(breaches, reused, similar, rep.score, personal)))
    rows.clear()

    if sort == "risk":
        entries.sort(key=lambda e: (-e.risk, e.row))
    elif sort == "site":
        entries.sort(key=lambda e: (e.site.lower(), e.row))

    summary = {
        "total": len(entries),
        "breached": sum(1 for e in entries if "breached" in e.issues),
        "weak": sum(1 for e in entries if "weak" in e.issues),
        "reused": sum(1 for e in entries if "reused" in e.issues),
        "reuse_groups": sum(1 for v in digest_counts.values() if v > 1),
        "similar": sum(1 for e in entries if "similar" in e.issues),
        "personal": sum(1 for e in entries if "personal" in e.issues),
        "ok": sum(1 for e in entries if not e.issues),
    }
    return {"file": os.path.basename(path), "format": fmt, "summary": summary,
            "network": network_note, "entries": [asdict(e) for e in entries]}


def _trunc(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 1] + "…"


def render_audit_table(result: Dict[str, object]) -> str:
    entries = result["entries"]
    out = []
    out.append(c("Pass Audit - {} ({} export)".format(result["file"], result["format"]), "bold"))
    out.append("")
    hdr = "{:<4} {:<5} {:<24} {:<26} {:<16} {:<12} {:<7} {}".format(
        "Row", "Risk", "Site", "Username", "Strength", "Breached", "Reused", "Issues")
    out.append(c(hdr, "bold"))
    out.append(c("-" * len(hdr), "dim"))
    for e in entries:  # type: ignore[union-attr]
        if e["breach_count"] is None:
            br = c("{:<12}".format("n/a"), "dim")
        elif e["breach_count"]:
            br = c("{:<12}".format("{:,}x".format(e["breach_count"])), "red", "bold")
        else:
            br = c("{:<12}".format("no"), "green")
        reused = c("{:<7}".format("x{}".format(e["reused_count"])), "yellow") if e["reused_count"] > 1 \
            else "{:<7}".format("-")
        strength = c("{:<16}".format("{} {}".format(e["score"], e["strength"])), SCORE_COLORS[e["score"]])
        issues = ", ".join(e["issues"]) if e["issues"] else c("OK", "green")
        if e["issues"]:
            issues = c(issues, "red" if "breached" in e["issues"] else "yellow")
        risk = c("{:<5}".format(e["risk"]), "red" if e["risk"] >= 50 else
                 "yellow" if e["risk"] >= 15 else "green")
        out.append("{:<4} {} {:<24} {:<26} {} {} {} {}".format(
            e["row"], risk, _trunc(e["site"], 24), _trunc(e["username"], 26), strength, br, reused, issues))
    s = result["summary"]
    out.append("")
    out.append("{} entries | {} | {} | {} ({} groups) | {} | {} | {}".format(
        s["total"],
        c("{} breached".format(s["breached"]), "red" if s["breached"] else "green"),
        c("{} weak".format(s["weak"]), "yellow" if s["weak"] else "green"),
        c("{} reused".format(s["reused"]), "yellow" if s["reused"] else "green"),
        s["reuse_groups"],
        c("{} similar".format(s["similar"]), "yellow" if s["similar"] else "green"),
        c("{} personal".format(s["personal"]), "yellow" if s["personal"] else "green"),
        c("{} OK".format(s["ok"]), "green")))
    fix_first = [e for e in sorted(entries, key=lambda e: (-e["risk"], e["row"])) if e["issues"]][:3]
    if fix_first:
        out.append(c("Fix first: ", "bold") + ", ".join(
            "{} (row {}, risk {})".format(_trunc(e["site"], 24), e["row"], e["risk"]) for e in fix_first))
    if result.get("network"):
        out.append(c("note: {}".format(result["network"]), "dim"))
    return "\n".join(out)


def render_audit_markdown(result: Dict[str, object]) -> str:
    """A shareable Markdown checklist. Contains no passwords."""
    s = result["summary"]  # type: ignore[assignment]
    out = ["# Pass Audit report: {} ({} export)".format(result["file"], result["format"]), "",
           "Generated by Pass Audit v{}. **Contains no passwords.**".format(__version__), "",
           "| Entries | Breached | Weak | Reused | Similar | Personal info | OK |",
           "|---:|---:|---:|---:|---:|---:|---:|",
           "| {total} | {breached} | {weak} | {reused} | {similar} | {personal} | {ok} |".format(**s),  # type: ignore[arg-type]
           "", "## To change (highest risk first)", ""]
    todo = [e for e in sorted(result["entries"], key=lambda e: (-e["risk"], e["row"]))  # type: ignore[arg-type]
            if e["issues"]]
    if not todo:
        out.append("Nothing to change. Nice work.")
    for e in todo:
        user = " ({})".format(e["username"].replace("|", "/")) if e["username"] else ""
        out.append("- [ ] **{}**{} - risk {}: {}".format(
            e["site"].replace("|", "/"), user, e["risk"], ", ".join(e["issues"])))
    if result.get("network"):
        out += ["", "_Note: {}_".format(result["network"])]
    return "\n".join(out) + "\n"


DELETE_WARNING = (
    "WARNING: '{path}' contains ALL your passwords in plain text.\n"
    "         Delete it now (and empty the trash), e.g.:  rm \"{path}\"  (macOS)\n"
    "         or  shred -u \"{path}\"  (Linux)  or  sdelete \"{path}\"  (Windows)."
)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

BANNER = r"""
  ___               _          _ _ _
 | _ \__ _ ______  /_\ _  _ __| (_) |_
 |  _/ _` (_-<_-< / _ \ || / _` | |  _|
 |_| \__,_/__/__//_/ \_\_,_\__,_|_|\__|   v{}  by w8eyzzz
""".format(__version__)


def read_secret(use_stdin: bool, prompt: str = "Password (hidden): ") -> str:
    if use_stdin:
        line = sys.stdin.readline()
        return line.rstrip("\r\n")
    return getpass.getpass(prompt)


def render_strength(rep: StrengthReport) -> str:
    lines = []
    lines.append("  {:<22} {}".format("Score:", score_badge(rep.score)))
    lines.append("  {:<22} {}".format("Length:", rep.length))
    lines.append("  {:<22} {}".format("Character classes:", ", ".join(rep.classes) or "-"))
    lines.append("  {:<22} ~{} bits  (naive {} bits)".format("Estimated entropy:", rep.entropy_bits, rep.naive_bits))
    lines.append("  {:<22} {}".format("Crack time offline:", c(human_time(rep.offline_seconds), "bold")
                                      + c("  @ 10B guesses/s", "dim")))
    lines.append("  {:<22} {}".format("Crack time online:", c(human_time(rep.online_seconds), "bold")
                                      + c("  @ 100 guesses/hour", "dim")))
    if rep.patterns:
        lines.append("  Patterns found:")
        for p in rep.patterns:
            # Show the kind only - the token is part of the password and is never printed.
            lines.append("    - {} ({} chars, ~{} bits)".format(
                p["kind"], len(p["token"]) if p["token"] != "<whole password>" else rep.length, p["bits"]))
    for w in rep.warnings:
        lines.append("  " + c("! " + w, "yellow"))
    for s in rep.suggestions:
        lines.append("  " + c("> " + s, "cyan"))
    return "\n".join(lines)


def strength_json(rep: StrengthReport) -> Dict[str, object]:
    d = asdict(rep)
    d["label"] = rep.label
    d["patterns"] = [{"kind": p["kind"], "length": len(p["token"]) if p["token"] != "<whole password>"
                      else rep.length, "bits": p["bits"]} for p in rep.patterns]
    d["offline_crack_time"] = human_time(rep.offline_seconds)
    d["online_crack_time"] = human_time(rep.online_seconds)
    return d


def cmd_check(args: argparse.Namespace) -> int:
    password = read_secret(args.stdin)
    if not password:
        print(c("No password entered.", "red"), file=sys.stderr)
        return 2
    rep = analyze(password, context_words(*args.context))
    client = PwnedClient(enabled=not args.no_network)
    breach: Optional[int] = None
    net_error = None
    if client.enabled:
        try:
            breach = client.breach_count(password)
        except PwnedLookupError as exc:
            net_error = str(exc)
    prefix = split_hash(password)[0]
    del password

    if breach:
        rep.score = 0
        rep.warnings.insert(0, "Seen in data breaches - attackers try it first.")

    if args.json:
        print(json.dumps({"breach_count": breach, "breached": bool(breach) if breach is not None else None,
                          "hash_prefix_sent": prefix if client.enabled else None,
                          "network_error": net_error, "strength": strength_json(rep)}, indent=2))
        return 1 if breach else 0

    print(c("Have I Been Pwned", "bold"))
    if not client.enabled:
        print("  " + c("skipped (--no-network)", "dim"))
    elif net_error:
        print("  " + c("lookup failed: " + net_error, "yellow"))
    elif breach:
        print("  " + c("PWNED: seen {:,} times in data breaches. Change it everywhere.".format(breach), "red", "bold"))
    else:
        print("  " + c("Not found in Pwned Passwords.", "green", "bold"))
    if client.enabled and not net_error:
        print("  " + c("only the SHA-1 prefix '{}' was sent (k-anonymity)".format(prefix), "dim"))
    print()
    print(c("Strength", "bold"))
    print(render_strength(rep))
    return 1 if breach else 0


def cmd_strength(args: argparse.Namespace) -> int:
    password = read_secret(args.stdin)
    rep = analyze(password, context_words(*args.context))
    del password
    if args.json:
        print(json.dumps(strength_json(rep), indent=2))
    else:
        print(c("Strength (offline analysis, nothing sent)", "bold"))
        print(render_strength(rep))
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    if not os.path.isfile(args.csv):
        print(c("File not found: {}".format(args.csv), "red"), file=sys.stderr)
        return 2
    client = PwnedClient(enabled=not args.no_network)
    try:
        result = audit_csv(args.csv, client, weak_threshold=args.weak_threshold,
                           progress=not args.json and sys.stderr.isatty(), sort=args.sort)
    except (ValueError, csv.Error, UnicodeDecodeError) as exc:
        print(c("Could not read CSV: {}".format(exc), "red"), file=sys.stderr)
        return 2
    if args.only_issues:
        result["entries"] = [e for e in result["entries"] if e["issues"]]  # type: ignore[index]
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(render_audit_table(result))
    if args.markdown:
        try:
            with open(args.markdown, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(render_audit_markdown(result))
        except OSError as exc:
            print(c("Could not write report: {}".format(exc), "red"), file=sys.stderr)
            return 2
        print(c("Markdown checklist (no passwords) saved to {}".format(args.markdown), "dim"),
              file=sys.stderr)
    print(file=sys.stderr)
    print(c(DELETE_WARNING.format(path=args.csv), "red", "bold"), file=sys.stderr)
    s = result["summary"]
    return 1 if (s["breached"] or s["weak"] or s["reused"] or s["similar"]  # type: ignore[index]
                 or s["personal"]) else 0


def cmd_generate(args: argparse.Namespace) -> int:
    out = []
    for _ in range(args.count):
        if args.passphrase:
            out.append(generate_passphrase(args.words, args.separator, args.capitalize, args.number))
        else:
            out.append(generate_password(args.length, not args.no_symbols, args.no_ambiguous))
    if args.passphrase:
        bits = passphrase_entropy(args.words, args.number)
    else:
        bits = password_entropy(args.length, not args.no_symbols, args.no_ambiguous)
    if args.json:
        print(json.dumps({"secrets": out, "entropy_bits": round(bits, 1)}, indent=2))
        return 0
    for s in out:
        print(c(s, "green", "bold"))
    print(c("~{:.0f} bits of entropy each | offline crack time: {}".format(
        bits, human_time(guesses_for_bits(bits) / OFFLINE_GUESSES_PER_SEC)), "dim"), file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    def global_flags(suppress: bool) -> argparse.ArgumentParser:
        # Flags work before or after the sub-command. Sub-parsers use SUPPRESS
        # defaults so they never overwrite a flag given before the sub-command.
        g = argparse.ArgumentParser(add_help=False)
        kw = {"default": argparse.SUPPRESS} if suppress else {}
        g.add_argument("--no-network", action="store_true",
                       help="never contact the Pwned Passwords API", **kw)
        g.add_argument("--no-color", action="store_true", help="disable coloured output", **kw)
        g.add_argument("--json", action="store_true", help="machine-readable JSON output", **kw)
        return g

    common = global_flags(True)
    p = argparse.ArgumentParser(
        prog="pass_audit.py", parents=[global_flags(False)],
        description="Pass Audit - defensive password auditing for your own passwords.",
        epilog="by w8eyzzz - https://github.com/nexus-ygk  (MIT)")
    p.add_argument("--version", action="version", version="%(prog)s {}".format(__version__))
    sub = p.add_subparsers(dest="command", metavar="COMMAND")

    pc = sub.add_parser("check", parents=[common], help="breach check (k-anonymity) + strength analysis")
    pc.add_argument("--stdin", action="store_true",
                    help="read the password from stdin instead of a hidden prompt")
    pc.add_argument("--context", action="append", default=[], metavar="WORD",
                    help="personal word to look for, e.g. the site or your username (repeatable)")
    pc.set_defaults(func=cmd_check)

    ps = sub.add_parser("strength", parents=[common], help="offline strength analysis only")
    ps.add_argument("--stdin", action="store_true", help="read the password from stdin")
    ps.add_argument("--context", action="append", default=[], metavar="WORD",
                    help="personal word to look for, e.g. the site or your username (repeatable)")
    ps.set_defaults(func=cmd_strength)

    pa = sub.add_parser("audit", parents=[common], help="audit a password-manager CSV export")
    pa.add_argument("csv", help="path to Bitwarden / Chrome / Brave / 1Password / LastPass CSV export")
    pa.add_argument("--only-issues", action="store_true", help="only list entries with problems")
    pa.add_argument("--weak-threshold", type=int, default=2, choices=range(0, 5), metavar="0-4",
                    help="scores at or below this are flagged weak (default 2)")
    pa.add_argument("--sort", choices=("row", "risk", "site"), default="row",
                    help="order of the table: CSV row (default), highest risk first, or site name")
    pa.add_argument("--markdown", metavar="FILE",
                    help="also save a Markdown to-do checklist of what to change (no passwords)")
    pa.set_defaults(func=cmd_audit)

    pg = sub.add_parser("generate", parents=[common], help="generate passwords or passphrases")
    pg.add_argument("-n", "--count", type=int, default=1, help="how many to generate")
    pg.add_argument("-l", "--length", type=int, default=20, help="password length (default 20)")
    pg.add_argument("--no-symbols", action="store_true", help="letters and digits only")
    pg.add_argument("--no-ambiguous", action="store_true", help="avoid look-alike characters (Il1O0)")
    pg.add_argument("-p", "--passphrase", action="store_true", help="diceware-style passphrase")
    pg.add_argument("-w", "--words", type=int, default=7, help="words per passphrase (default 7, ~72 bits)")
    pg.add_argument("-s", "--separator", default="-", help="passphrase separator (default '-')")
    pg.add_argument("-c", "--capitalize", action="store_true", help="capitalise each word")
    pg.add_argument("--number", action="store_true", help="append a random number")
    pg.set_defaults(func=cmd_generate)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.no_color or args.json:
        Color.enabled = False
    if not getattr(args, "command", None):
        print(c(BANNER, "cyan"))
        parser.print_help()
        return 0
    if args.command == "generate":
        if args.count < 1 or (not args.passphrase and args.length < 4) or (args.passphrase and args.words < 1):
            parser.error("count must be >= 1, length >= 4, words >= 1")
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print(file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
