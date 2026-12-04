from __future__ import annotations
from ui import Message, Screen, Store
RUNWAY_START, RUNWAY_LEN = (0, 3000)
DEST_START = 60000
STALL = 55
FLIGHT_KEY = 'flight-sim'

class Flight:

    def __init__(self):
        self.x, self.alt, self.speed10, self.vs = (0, 0, 0, 0)
        self.throttle, self.pitch, self.flaps, self.gear = (0, 0, 1, True)
        self.fuel, self.t, self.brakes = (4000, 0, False)
        self.state, self.note = ('parked', 'throttle up (+) to roll, pull up (up) past 70 m/s to lift off')

    @property
    def speed(self):
        return self.speed10 // 10

    def stall_speed(self):
        return STALL + (0 if self.flaps else 10)

    def on_runway(self):
        return RUNWAY_START <= self.x <= RUNWAY_START + RUNWAY_LEN or DEST_START <= self.x <= DEST_START + RUNWAY_LEN

    def step(self):
        """One second. Integer physics: thrust minus drag changes speed; pitch and lift change height."""
        if self.state in ('landed', 'crashed'):
            return
        self.t += 1
        power = self.throttle if self.fuel > 0 else 0
        self.fuel = max(0, self.fuel - (power + 19) // 20)
        thrust = power * 3 // 10
        drag = self.speed * self.speed // 450 + self.flaps * 2 + (2 if self.gear else 0)
        if self.alt == 0 and self.brakes:
            drag += 8
        climb_cost = self.pitch * 2 if self.alt > 0 else 0
        self.speed10 = max(0, self.speed10 + thrust - drag - climb_cost)
        stall = self.stall_speed()
        if self.alt == 0 and self.speed < 70 and (self.state != 'flying'):
            self.vs = 0
        elif self.speed < stall:
            self.vs = max(-40, self.vs - 3)
            self.note = 'STALL - push the nose down and add power'
        else:
            lift = (self.speed - stall) * (self.pitch + 2) // 12 + self.flaps
            self.vs = max(-30, min(25, lift - 2))
        self.x += self.speed
        self.alt += self.vs
        if self.alt > 0 and self.state != 'flying':
            self.state, self.note = ('flying', 'airborne: raise the gear (g) and flaps (f), climb, then fly to the far runway')
        if self.alt <= 0:
            self.alt = 0
            if self.state == 'flying':
                self.touchdown()
            if self.state == 'landed-roll' and self.speed == 0:
                self.state = 'landed'
                self.note = 'stopped. Well flown.' if DEST_START <= self.x <= DEST_START + RUNWAY_LEN else 'stopped.'
            elif self.state == 'parked' and self.speed > 0:
                self.state = 'rolling'
            if self.state in ('rolling', 'landed-roll') and (not self.on_runway()):
                self.state, self.note = ('crashed', 'ran off the end of the runway')
        if self.alt > 9000:
            self.alt, self.vs = (9000, 0)

    def touchdown(self):
        sink = -self.vs
        problems = []
        if sink > 4:
            problems.append(f'sink rate {sink} m/s (4 or less)')
        if self.speed > 85:
            problems.append(f'speed {self.speed} m/s (85 or less)')
        if not self.gear:
            problems.append('gear up')
        if self.pitch < -4:
            problems.append(f'nose down {self.pitch} (-4 or more)')
        if not self.on_runway():
            problems.append('not on a runway')
        if problems:
            self.state, self.note = ('crashed', 'crashed: ' + ', '.join(problems))
        else:
            self.state, self.vs = ('landed-roll', 0)
            self.note = 'touchdown! brakes (b) and idle (-) to stop on the runway'

    def score(self):
        """A landing at the destination: higher is better; fuel left and a soft landing count."""
        if self.state != 'landed' or not DEST_START <= self.x <= DEST_START + RUNWAY_LEN:
            return 0
        return 1000 + self.fuel - self.t // 10

class FlightScreen(Screen):
    title = 'Flight Simulator'
    help = 'Space 1 s   t 10 s   +/- throttle   up/down pitch   f flaps   g gear   b brakes   r restart   Esc leave'

    def __init__(self, host):
        self.store = Store(host)
        self.f = Flight()

    def profile(self, w):
        """A side view: you, the ground and both runways, scaled to fit."""
        span = DEST_START + RUNWAY_LEN + 2000
        cells = max(10, w)
        ground = ['_'] * cells
        for start in (RUNWAY_START, DEST_START):
            for c in range(start * cells // span, min(cells, (start + RUNWAY_LEN) * cells // span + 1)):
                ground[c] = '='
        sky = [' '] * cells
        col = min(cells - 1, max(0, self.f.x * cells // span))
        rows = []
        level = min(4, self.f.alt // 300)
        for r in range(4, 0, -1):
            line = sky[:]
            if level == r:
                line[col] = '>'
            rows.append(''.join(line))
        g = ground[:]
        if level == 0:
            g[col] = '>'
        rows.append(''.join(g))
        return rows

    def render(self, w, h):
        f = self.f
        best = self.store.load(FLIGHT_KEY, {}) or {}
        to_go = DEST_START - f.x
        return ['', f'  time {f.t:>4} s    state {f.state}', f'  altitude {f.alt:>5} m   climb {f.vs:>4} m/s   speed {f.speed:>3} m/s (stall {f.stall_speed()})', f"  throttle {f.throttle:>3}%   pitch {f.pitch:>3}   flaps {f.flaps}   gear {('down' if f.gear else 'up')}   brakes {('on' if f.brakes else 'off')}   fuel {f.fuel} kg", f"  destination runway {('behind you' if to_go < 0 else str(to_go) + ' m ahead')}", ''] + ['  ' + r for r in self.profile(max(20, w - 6))] + ['', '  ' + f.note, '', f"  best landing score {best.get('best', 0)}   landings {best.get('landings', 0)}   crashes {best.get('crashes', 0)}"]

    def finish(self):
        f = self.f
        d = self.store.load(FLIGHT_KEY, {}) or {}
        if not isinstance(d, dict):
            d = {}
        if f.state == 'crashed':
            d['crashes'] = d.get('crashes', 0) + 1
        elif f.state == 'landed' and f.score():
            d['landings'] = d.get('landings', 0) + 1
            d['best'] = max(d.get('best', 0), f.score())
        self.store.save(FLIGHT_KEY, d)

    def advance(self, n):
        f = self.f
        for _ in range(n):
            before = f.state
            f.step()
            if f.state != before and f.state in ('landed', 'crashed'):
                self.finish()
                break

    def key(self, k):
        f = self.f
        if k == 'escape':
            return ('pop', None)
        if k == 'r':
            self.f = Flight()
            return None
        if f.state in ('landed', 'crashed'):
            return None
        if k in ('+', '='):
            f.throttle = min(100, f.throttle + 10)
        elif k in ('-', '_'):
            f.throttle = max(0, f.throttle - 10)
        elif k == 'up':
            f.pitch = min(15, f.pitch + 1)
        elif k == 'down':
            f.pitch = max(-10, f.pitch - 1)
        elif k == 'f':
            f.flaps = (f.flaps + 1) % 3
        elif k == 'g':
            if f.alt == 0 and f.gear:
                f.note = 'the gear cannot come up on the ground'
            else:
                f.gear = not f.gear
        elif k == 'b':
            f.brakes = not f.brakes
        elif k == ' ':
            self.advance(1)
        elif k == 't':
            self.advance(10)
        return None

def make_flight(host, e=None):
    return FlightScreen(host)
