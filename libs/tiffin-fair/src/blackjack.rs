//! Blackjack against the Dabao, from a deck it commits to before the first card.
//!
//! | Op | Request | Reply on Ok |
//! | --- | --- | --- |
//! | 1 key | — | the app's P-256 public key (x ‖ y, 64 bytes) |
//! | 2 state | — | the state (below) |
//! | 3 deal | bet u32le, the player's seed (16 bytes) | the state |
//! | 4 hit, 5 stand, 6 double | — | the state |
//! | 7 refill | — (only with no chips left) | the state |
//!
//! State: chips u32le, hands dealt u32le, phase u8 (0 no hand yet, 1 the player's turn, 2 over),
//! then, with a hand: hand u32le, bet u32le, outcome u8 (0 playing, 1 win, 2 blackjack, 3 push,
//! 4 lose), paid u32le, seed (16), commitment (32), signature (64), the player's cards (count
//! u8, cards), the dealer's (count u8, cards: only the first while the player plays), and once
//! the hand is over the salt (16) and the deck (52). A card is 0-51: rank `c % 13` (0 ace, 1-9
//! two to ten, 10-12 jack, queen, king), suit `c / 13`.
//!
//! **Fairness.** Before dealing, the device shuffles one deck with its true random number
//! generator and commits to it: `SHA-256("tiffin.deck.v1\0" ‖ salt ‖ deck)`. It signs
//! `"tiffin.blackjack.v1\0" ‖ hand u32le ‖ seed ‖ commitment` with the app's P-256 key, so the
//! commitment is the Dabao's and belongs to this hand and this request. Cards come off the deck
//! in order: player, dealer, player, dealer (the hole card), then the player's hits, then the
//! dealer's draws. After the hand, the salt and deck let the computer check that every card
//! shown was the next one of the committed deck: the device could not change the deck after
//! seeing how the player played. The device sees the player's seed before shuffling; the seed
//! makes each signature fresh, it doesn't mix into the shuffle.
//!
//! **Rules.** One deck, shuffled for every hand. Dealer stands on all 17s and checks for
//! blackjack first. Blackjack pays 3 to 2 (rounded down), a win 1 to 1. Double down on the first
//! two cards, for one more card. No splits, no insurance. The chips start at 100 and live in the
//! app's storage: the bet leaves them when the hand is dealt, so unplugging doesn't undo a loss.

use alloc::vec::Vec;

use crate::{sha256, Device, Draw};

pub const OP_KEY: u8 = 1;
pub const OP_STATE: u8 = 2;
pub const OP_DEAL: u8 = 3;
pub const OP_HIT: u8 = 4;
pub const OP_STAND: u8 = 5;
pub const OP_DOUBLE: u8 = 6;
pub const OP_REFILL: u8 = 7;

pub const ST_OK: u8 = 0;
pub const ST_BAD_INPUT: u8 = 1;
/// A hand is being played: finish it first.
pub const ST_PLAYING: u8 = 2;
/// No hand is being played.
pub const ST_NO_HAND: u8 = 3;
/// The bet is 0 or more than the chips (or a refill with chips left).
pub const ST_BET: u8 = 4;
/// The device's storage failed (or the device has no keys yet).
pub const ST_STORAGE: u8 = 5;
/// The key service didn't answer (is the device set up?).
pub const ST_KEYS: u8 = 6;

pub const PLAYING: u8 = 0;
pub const WIN: u8 = 1;
pub const BLACKJACK: u8 = 2;
pub const PUSH: u8 = 3;
pub const LOSE: u8 = 4;

pub const START_CHIPS: u32 = 100;
pub const SEED: usize = 16;
pub const DECK_DOMAIN: &[u8] = b"tiffin.deck.v1\0";
pub const SIGN_DOMAIN: &[u8] = b"tiffin.blackjack.v1\0";
const RECORD_VERSION: u8 = 1;

#[derive(Clone, Copy)]
struct Bank {
    chips: u32,
    hands: u32,
}

impl Bank {
    fn record(&self) -> [u8; 9] {
        let mut r = [RECORD_VERSION; 9];
        r[1..5].copy_from_slice(&self.chips.to_le_bytes());
        r[5..].copy_from_slice(&self.hands.to_le_bytes());
        r
    }
}

#[derive(Clone)]
struct Hand {
    no: u32,
    bet: u32,
    seed: [u8; SEED],
    salt: [u8; 16],
    deck: [u8; 52],
    commit: [u8; 32],
    sig: [u8; 64],
    next: usize,
    player: Vec<u8>,
    dealer: Vec<u8>,
    outcome: u8,
    paid: u32,
}

impl Hand {
    fn draw(&mut self) -> u8 {
        let c = self.deck[self.next];
        self.next += 1;
        c
    }
}

/// The best total of `cards` and whether an ace counts 11 in it (a soft total).
pub fn total(cards: &[u8]) -> (u8, bool) {
    let mut t = 0u8;
    let mut ace = false;
    for &c in cards {
        let r = c % 13;
        ace |= r == 0;
        t += if r == 0 { 1 } else if r >= 9 { 10 } else { r + 1 };
    }
    if ace && t + 10 <= 21 { (t + 10, true) } else { (t, false) }
}

fn natural(cards: &[u8]) -> bool { cards.len() == 2 && total(cards).0 == 21 }

pub fn commitment(salt: &[u8], deck: &[u8]) -> [u8; 32] { sha256(&[DECK_DOMAIN, salt, deck]) }

/// The signed message of a hand.
pub fn message(hand: u32, seed: &[u8], commit: &[u8; 32]) -> Vec<u8> {
    [SIGN_DOMAIN, &hand.to_le_bytes(), seed, commit].concat()
}

#[derive(Default)]
pub struct Blackjack {
    bank: Option<Bank>,
    hand: Option<Hand>,
}

impl Blackjack {
    pub fn new() -> Blackjack { Blackjack::default() }

    pub fn handle(&mut self, p: &[u8], dev: &mut impl Device) -> Vec<u8> {
        let r = match p {
            [OP_KEY] => dev.public().map(|k| [&[ST_OK][..], &k].concat()),
            [OP_STATE] => self.bank(dev).map(|_| self.state()),
            [OP_DEAL, rest @ ..] if rest.len() == 4 + SEED => {
                let bet = u32::from_le_bytes(rest[..4].try_into().unwrap());
                self.deal(bet, rest[4..].try_into().unwrap(), dev)
            }
            [op @ (OP_HIT | OP_STAND | OP_DOUBLE)] => self.play(*op, dev),
            [OP_REFILL] => self.refill(dev),
            _ => Err(ST_BAD_INPUT),
        };
        r.unwrap_or_else(|st| alloc::vec![st])
    }

    fn playing(&self) -> bool { self.hand.as_ref().is_some_and(|h| h.outcome == PLAYING) }

    fn bank(&mut self, dev: &mut impl Device) -> Result<Bank, u8> {
        if let Some(b) = self.bank {
            return Ok(b);
        }
        let b = match dev.load()? {
            Some(r) if r.len() == 9 && r[0] == RECORD_VERSION => Bank {
                chips: u32::from_le_bytes(r[1..5].try_into().unwrap()),
                hands: u32::from_le_bytes(r[5..].try_into().unwrap()),
            },
            _ => Bank { chips: START_CHIPS, hands: 0 },
        };
        Ok(*self.bank.insert(b))
    }

    fn deal(&mut self, bet: u32, seed: [u8; SEED], dev: &mut impl Device) -> Result<Vec<u8>, u8> {
        if self.playing() {
            return Err(ST_PLAYING);
        }
        let bank = self.bank(dev)?;
        if bet == 0 || bet > bank.chips {
            return Err(ST_BET);
        }
        let mut deck: [u8; 52] = core::array::from_fn(|i| i as u8);
        let mut draw = Draw::new(dev);
        for i in (1..52).rev() {
            let j = draw.below(i + 1)? as usize;
            deck.swap(i, j);
        }
        let salt: [u8; 16] = dev.random()?[..16].try_into().unwrap();
        let commit = commitment(&salt, &deck);
        let no = bank.hands.wrapping_add(1);
        let sig = dev.sign(&sha256(&[&message(no, &seed, &commit)]))?;
        let bank = Bank { chips: bank.chips - bet, hands: no };
        dev.save(&bank.record())?;
        self.bank = Some(bank);
        let mut h = Hand {
            no,
            bet,
            seed,
            salt,
            deck,
            commit,
            sig,
            next: 0,
            player: Vec::new(),
            dealer: Vec::new(),
            outcome: PLAYING,
            paid: 0,
        };
        for _ in 0..2 {
            let p = h.draw();
            h.player.push(p);
            let d = h.draw();
            h.dealer.push(d);
        }
        if natural(&h.player) || natural(&h.dealer) {
            // the dealer checks for blackjack first: the hand ends at once
            self.settle(h, bank, dev)?;
        } else {
            self.hand = Some(h);
        }
        Ok(self.state())
    }

    fn play(&mut self, op: u8, dev: &mut impl Device) -> Result<Vec<u8>, u8> {
        if !self.playing() {
            return Err(ST_NO_HAND);
        }
        let mut bank = self.bank(dev)?;
        // changes go to copies: the hand only moves on once the chips are saved
        let mut h = self.hand.clone().unwrap();
        if op == OP_DOUBLE {
            if h.player.len() != 2 || bank.chips < h.bet {
                return Err(ST_BET);
            }
            bank.chips -= h.bet;
            h.bet *= 2;
        }
        if op != OP_STAND {
            let c = h.draw();
            h.player.push(c);
        }
        if op == OP_HIT && total(&h.player).0 < 21 {
            self.hand = Some(h);
        } else {
            // stand, double, 21 or bust: the dealer plays and the hand ends
            self.settle(h, bank, dev)?;
        }
        Ok(self.state())
    }

    fn settle(&mut self, mut h: Hand, mut bank: Bank, dev: &mut impl Device) -> Result<(), u8> {
        let p = total(&h.player).0;
        let (pn, dn) = (natural(&h.player), natural(&h.dealer));
        if p <= 21 && !pn && !dn {
            while total(&h.dealer).0 < 17 {
                let c = h.draw();
                h.dealer.push(c);
            }
        }
        let d = total(&h.dealer).0;
        (h.outcome, h.paid) = if p > 21 {
            (LOSE, 0)
        } else if pn && dn {
            (PUSH, h.bet)
        } else if pn {
            (BLACKJACK, h.bet + h.bet * 3 / 2)
        } else if dn {
            (LOSE, 0)
        } else if d > 21 || p > d {
            (WIN, 2 * h.bet)
        } else if p == d {
            (PUSH, h.bet)
        } else {
            (LOSE, 0)
        };
        bank.chips = bank.chips.saturating_add(h.paid);
        dev.save(&bank.record())?;
        self.bank = Some(bank);
        self.hand = Some(h);
        Ok(())
    }

    fn refill(&mut self, dev: &mut impl Device) -> Result<Vec<u8>, u8> {
        if self.playing() {
            return Err(ST_PLAYING);
        }
        let mut bank = self.bank(dev)?;
        if bank.chips > 0 {
            return Err(ST_BET);
        }
        bank.chips = START_CHIPS;
        dev.save(&bank.record())?;
        self.bank = Some(bank);
        Ok(self.state())
    }

    fn state(&self) -> Vec<u8> {
        let bank = self.bank.expect("the bank is read before any reply");
        let mut out = alloc::vec![ST_OK];
        out.extend_from_slice(&bank.chips.to_le_bytes());
        out.extend_from_slice(&bank.hands.to_le_bytes());
        let Some(h) = &self.hand else {
            out.push(0);
            return out;
        };
        let over = h.outcome != PLAYING;
        out.push(if over { 2 } else { 1 });
        out.extend_from_slice(&h.no.to_le_bytes());
        out.extend_from_slice(&h.bet.to_le_bytes());
        out.push(h.outcome);
        out.extend_from_slice(&h.paid.to_le_bytes());
        out.extend_from_slice(&h.seed);
        out.extend_from_slice(&h.commit);
        out.extend_from_slice(&h.sig);
        out.push(h.player.len() as u8);
        out.extend_from_slice(&h.player);
        let shown = if over { &h.dealer[..] } else { &h.dealer[..1] };
        out.push(shown.len() as u8);
        out.extend_from_slice(shown);
        if over {
            out.extend_from_slice(&h.salt);
            out.extend_from_slice(&h.deck);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::{verify, Fake};

    /// A state reply, read as the computer reads it.
    #[derive(Debug)]
    struct State {
        chips: u32,
        hands: u32,
        phase: u8,
        no: u32,
        bet: u32,
        outcome: u8,
        paid: u32,
        seed: Vec<u8>,
        commit: [u8; 32],
        sig: Vec<u8>,
        player: Vec<u8>,
        dealer: Vec<u8>,
        salt: Vec<u8>,
        deck: Vec<u8>,
    }

    fn parse(r: &[u8]) -> State {
        assert_eq!(r[0], ST_OK, "{r:?}");
        let u32_at = |i: usize| u32::from_le_bytes(r[i..i + 4].try_into().unwrap());
        let mut s = State {
            chips: u32_at(1),
            hands: u32_at(5),
            phase: r[9],
            no: 0,
            bet: 0,
            outcome: 0,
            paid: 0,
            seed: Vec::new(),
            commit: [0; 32],
            sig: Vec::new(),
            player: Vec::new(),
            dealer: Vec::new(),
            salt: Vec::new(),
            deck: Vec::new(),
        };
        if s.phase == 0 {
            assert_eq!(r.len(), 10);
            return s;
        }
        (s.no, s.bet, s.outcome, s.paid) = (u32_at(10), u32_at(14), r[18], u32_at(19));
        s.seed = r[23..39].to_vec();
        s.commit = r[39..71].try_into().unwrap();
        s.sig = r[71..135].to_vec();
        let mut i = 135;
        let np = r[i] as usize;
        s.player = r[i + 1..i + 1 + np].to_vec();
        i += 1 + np;
        let nd = r[i] as usize;
        s.dealer = r[i + 1..i + 1 + nd].to_vec();
        i += 1 + nd;
        if s.phase == 2 {
            s.salt = r[i..i + 16].to_vec();
            s.deck = r[i + 16..i + 68].to_vec();
            i += 68;
        }
        assert_eq!(i, r.len());
        s
    }

    /// What the computer checks after a hand: signature, commitment, a whole deck, every card
    /// in the order dealt.
    fn check_fair(key: &[u8], s: &State) {
        assert!(verify(key, &message(s.no, &s.seed, &s.commit), &s.sig), "signed by the app");
        assert_eq!(commitment(&s.salt, &s.deck), s.commit, "the deck committed to");
        let mut sorted = s.deck.clone();
        sorted.sort();
        assert_eq!(sorted, (0..52).collect::<Vec<u8>>(), "one of each card");
        let d = &s.deck;
        assert_eq!(&s.player[..2], [d[0], d[2]]);
        assert_eq!(&s.dealer[..2], [d[1], d[3]]);
        let hits = s.player.len() - 2;
        assert_eq!(&s.player[2..], &d[4..4 + hits]);
        assert_eq!(&s.dealer[2..], &d[4 + hits..4 + hits + s.dealer.len() - 2]);
    }

    fn deal(bet: u32, seed: u8) -> Vec<u8> { [&[OP_DEAL][..], &bet.to_le_bytes(), &[seed; SEED]].concat() }

    #[test]
    fn totals() {
        // card numbers: ace 0, two 1, ..., ten 9, jack 10, queen 11, king 12 (suit 0)
        assert_eq!(total(&[0, 12]), (21, true));
        assert_eq!(total(&[0, 0, 8]), (21, true));
        assert_eq!(total(&[0, 5, 12]), (17, false));
        assert_eq!(total(&[0, 5]), (17, true));
        assert_eq!(total(&[0, 0]), (12, true));
        assert_eq!(total(&[9, 10, 1]), (22, false));
        assert_eq!(total(&[13 + 0, 26 + 0, 39 + 0, 0]), (14, true));
        assert!(natural(&[0, 9 + 13]) && !natural(&[0, 4, 5]));
    }

    #[test]
    fn hands_play_out_fairly_and_pay_right() {
        let mut d = Fake::new(11);
        let mut bj = Blackjack::new();
        let key = bj.handle(&[OP_KEY], &mut d)[1..].to_vec();
        let start = parse(&bj.handle(&[OP_STATE], &mut d));
        assert_eq!((start.chips, start.hands, start.phase), (START_CHIPS, 0, 0));

        let mut seen = [0u32; 5];
        let mut chips = START_CHIPS;
        for n in 1..=400u32 {
            if chips == 0 {
                chips = parse(&bj.handle(&[OP_REFILL], &mut d)).chips;
            }
            let bet = (n % 5 + 1).min(chips);
            let mut s = parse(&bj.handle(&deal(bet, n as u8), &mut d));
            let paid = if s.phase == 2 { s.paid } else { 0 }; // a blackjack ends the hand at once
            assert_eq!((s.no, s.hands, s.chips), (n, n, chips - bet + paid));
            assert_eq!(s.seed, [n as u8; SEED]);
            // a simple player: double on 10 or 11, hit below 17, else stand
            while s.phase == 1 {
                assert_eq!(s.dealer.len(), 1, "the hole card stays hidden");
                assert!(s.salt.is_empty() && s.deck.is_empty(), "the deck stays hidden");
                let t = total(&s.player).0;
                let op = if s.player.len() == 2 && (10..=11).contains(&t) && s.chips >= s.bet {
                    OP_DOUBLE
                } else if t < 17 {
                    OP_HIT
                } else {
                    OP_STAND
                };
                s = parse(&bj.handle(&[op], &mut d));
            }
            check_fair(&key, &s);
            let (p, dl) = (total(&s.player).0, total(&s.dealer).0);
            match s.outcome {
                LOSE => assert!(p > 21 || (natural(&s.dealer) && !natural(&s.player)) || (dl <= 21 && dl > p)),
                WIN => assert!(p <= 21 && (dl > 21 || p > dl) && s.paid == 2 * s.bet),
                PUSH => assert!(p == dl && s.paid == s.bet),
                BLACKJACK => assert!(natural(&s.player) && !natural(&s.dealer) && s.paid == s.bet * 5 / 2),
                o => panic!("outcome {o}"),
            }
            if p <= 21 && !natural(&s.player) && !natural(&s.dealer) {
                assert!(dl >= 17, "the dealer draws to 17");
                assert!(total(&s.dealer[..s.dealer.len() - 1]).0 < 17 || s.dealer.len() == 2, "and stops there");
            }
            assert_eq!(s.chips, chips - s.bet + s.paid, "only the bet and the payout move the chips");
            chips = s.chips;
            seen[s.outcome as usize] += 1;
        }
        assert!(seen[1..].iter().all(|&n| n > 0), "every outcome came up: {seen:?}");
    }

    #[test]
    fn one_hand_at_a_time() {
        let mut d = Fake::new(12);
        let mut bj = Blackjack::new();
        assert_eq!(bj.handle(&[OP_HIT], &mut d), [ST_NO_HAND]);
        // deal until a hand doesn't end at once (a blackjack)
        let s = loop {
            let s = parse(&bj.handle(&deal(1, 0), &mut d));
            if s.phase == 1 {
                break s;
            }
        };
        assert_eq!(bj.handle(&deal(1, 0), &mut d), [ST_PLAYING]);
        assert_eq!(bj.handle(&[OP_REFILL], &mut d), [ST_PLAYING]);
        let after = parse(&bj.handle(&[OP_STAND], &mut d));
        assert_eq!((after.phase, after.no), (2, s.no));
        assert_eq!(bj.handle(&[OP_STAND], &mut d), [ST_NO_HAND]);
        assert_eq!(bj.handle(&[OP_DOUBLE], &mut d), [ST_NO_HAND]);
    }

    #[test]
    fn bets_and_refills() {
        let mut d = Fake::new(13);
        let mut bj = Blackjack::new();
        assert_eq!(bj.handle(&deal(0, 0), &mut d), [ST_BET]);
        assert_eq!(bj.handle(&deal(START_CHIPS + 1, 0), &mut d), [ST_BET]);
        assert_eq!(bj.handle(&[OP_REFILL], &mut d), [ST_BET], "only when the chips are gone");
        assert_eq!(d.saves, 0);
        // all in until broke
        loop {
            let mut s = parse(&bj.handle(&[OP_STATE], &mut d));
            if s.chips == 0 {
                break;
            }
            s = parse(&bj.handle(&deal(s.chips, 0), &mut d));
            if s.phase == 1 {
                assert_eq!(bj.handle(&[OP_DOUBLE], &mut d), [ST_BET], "no chips left to double");
                bj.handle(&[OP_STAND], &mut d);
            }
        }
        assert_eq!(parse(&bj.handle(&[OP_REFILL], &mut d)).chips, START_CHIPS);
    }

    #[test]
    fn chips_survive_a_restart_and_a_failed_save_changes_nothing() {
        let mut d = Fake::new(14);
        let mut bj = Blackjack::new();
        let s = parse(&bj.handle(&deal(10, 0), &mut d));
        let after = if s.phase == 1 { parse(&bj.handle(&[OP_STAND], &mut d)) } else { s };

        // the app starts again: same chips and hand count, no hand
        let mut bj = Blackjack::new();
        let s = parse(&bj.handle(&[OP_STATE], &mut d));
        assert_eq!((s.chips, s.hands, s.phase), (after.chips, 1, 0));

        d.fail_save = true;
        assert_eq!(bj.handle(&deal(5, 0), &mut d), [99]);
        let s = parse(&bj.handle(&[OP_STATE], &mut d));
        assert_eq!((s.chips, s.hands, s.phase), (after.chips, 1, 0), "nothing dealt");

        d.fail_save = false;
        let s = loop {
            let s = parse(&bj.handle(&deal(1, 0), &mut d));
            if s.phase == 1 {
                break s;
            }
        };
        d.fail_save = true;
        assert_eq!(bj.handle(&[OP_STAND], &mut d), [99]);
        let again = parse(&bj.handle(&[OP_STATE], &mut d));
        assert_eq!((again.phase, again.player, again.chips), (1, s.player.clone(), s.chips), "still the player's turn");
        d.fail_save = false;
        assert_eq!(parse(&bj.handle(&[OP_STAND], &mut d)).phase, 2);
    }

    #[test]
    fn a_hand_dealt_is_paid_for_even_if_left() {
        let mut d = Fake::new(15);
        let mut bj = Blackjack::new();
        let s = loop {
            let s = parse(&bj.handle(&deal(20, 0), &mut d));
            if s.phase == 1 {
                break s;
            }
        };
        // unplugged mid-hand: the bet is gone
        let mut bj = Blackjack::new();
        assert_eq!(parse(&bj.handle(&[OP_STATE], &mut d)).chips, s.chips);
    }

    #[test]
    fn bad_requests() {
        let mut d = Fake::new(16);
        let mut bj = Blackjack::new();
        for req in [&[][..], &[OP_KEY, 0], &[OP_STATE, 0], &[OP_DEAL, 1, 0, 0, 0], &[OP_HIT, 0], &[8]] {
            assert_eq!(bj.handle(req, &mut d), [ST_BAD_INPUT], "{req:?}");
        }
    }
}
