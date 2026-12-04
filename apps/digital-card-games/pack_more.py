from __future__ import annotations
import qnum
import random
from ui import Message, Screen, Store

def hand_value(cards) -> int:
    """Cards are ranks 1..13 (1 = ace, 11-13 = court). Best total not over 21."""
    t = sum((min(c, 10) for c in cards))
    return t + 10 if 1 in cards and t + 10 <= 21 else t

def card_name(c) -> str:
    return {1: 'A', 11: 'J', 12: 'Q', 13: 'K'}.get(c, str(c))

class BlackjackScreen(Screen):
    title = 'Digital Card Games - Blackjack'
    help = 'h hit   s stand   n new hand   Esc back'

    def __init__(self, host, seed=None):
        self.st, self.rng, self.wins, self.losses, self.pushes = (Store(host), random.Random(seed), 0, 0, 0)
        d = self.st.load('score', {})
        if isinstance(d, dict):
            self.wins, self.losses, self.pushes = (d.get(k, 0) if isinstance(d.get(k), int) and 0 <= d.get(k) < 10 ** 9 else 0 for k in ('w', 'l', 'p'))
        self.deal()

    def deal(self):
        self.deck = [r for r in range(1, 14) for _ in range(4)]
        self.rng.shuffle(self.deck)
        self.me, self.dealer, self.over, self.result = ([self.deck.pop(), self.deck.pop()], [self.deck.pop(), self.deck.pop()], False, '')
        if hand_value(self.me) == 21:
            self.stand()

    def stand(self):
        while hand_value(self.dealer) < 17:
            self.dealer.append(self.deck.pop())
        self.finish()

    def finish(self):
        m, d = (hand_value(self.me), hand_value(self.dealer))
        if m > 21:
            self.result, self.losses = ('Bust. Dealer wins.', self.losses + 1)
        elif d > 21 or m > d:
            self.result, self.wins = ('You win.', self.wins + 1)
        elif m < d:
            self.result, self.losses = ('Dealer wins.', self.losses + 1)
        else:
            self.result, self.pushes = ('Push.', self.pushes + 1)
        self.over = True
        self.st.save('score', {'w': self.wins, 'l': self.losses, 'p': self.pushes})

    def render(self, w, h):
        show = self.dealer if self.over else [self.dealer[0]]
        return ['', '  Dealer: ' + ' '.join((card_name(c) for c in show)) + ('' if self.over else ' ?') + (f'  = {hand_value(self.dealer)}' if self.over else ''), '  You:    ' + ' '.join((card_name(c) for c in self.me)) + f'  = {hand_value(self.me)}', '', '  ' + (self.result or 'Hit or stand?'), '', f'  won {self.wins}  lost {self.losses}  push {self.pushes}   (no money: this is a card game, not gambling)', '  Solitaire and other card games are not built.']

    def key(self, k):
        if k == 'escape':
            return ('pop', None)
        if k == 'n':
            self.deal()
            return
        if self.over:
            return
        if k == 'h':
            self.me.append(self.deck.pop())
            if hand_value(self.me) >= 21:
                self.stand() if hand_value(self.me) == 21 else self.finish()
        elif k == 's':
            self.stand()
