# Hukix Skill — Interface Motion

**Skill name:** `interface-motion`

**Purpose:** Design web UI motion that feels physical and calm: gestures that
follow the finger, transitions that can be interrupted, and restraint
everywhere else.

## When to use

- Building or reviewing drag, swipe, sheet, or carousel interactions.
- Animations feel stiff, bouncy in the wrong place, or slow to respond.
- A design review asks why an interface feels cheap or tiring.

## Workflow

1. **Motion must answer.** Every animation explains a change: where a thing
   came from, where it went, or that the tap registered. Decoration that
   explains nothing gets cut.
2. **Follow the input.** Dragged elements track the pointer 1:1, with
   velocity carried into the release animation. No lag, no rubber-banding
   beyond a small, damped overscroll.
3. **Interruptible always.** A new touch or click mid-animation takes over
   from the current position — never queue, never restart from zero.
4. **Springs over fixed easing** for spatial movement; short fades for
   opacity. Keep most UI motion under ~300ms; longer only for large travel.
5. **Typography and spacing carry the polish.** Optical sizing, tight
   tracking on large text, consistent spacing scale — motion cannot fix a
   layout that is off.
6. **Respect reduced motion.** Honour `prefers-reduced-motion`: replace
   travel with fades, keep state changes clear.
7. **Proof check.** Test on a slow device profile: 60fps during gesture,
   no layout shift, focus visible, touch targets unchanged by animation.

## Source note

Idea seen in the public skills directory (gethamster/skills, MIT). Written
in Hukix's own words; no text copied.
