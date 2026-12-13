# Hukix Skill — Voice Clone

**Skill name:** `voice-clone`

**Purpose:** Help the user create and use a synthetic copy of their own voice —
speak typed text, narrate long content, or dub their own video into another
language — with consent checked first and every output marked as AI-generated.

## Hard boundary — read this first

Voice cloning is only done with a voice the user owns or has explicit
permission to use. Before any recording, upload, or generation, confirm one
of these:

- It is the user's own voice.
- The voice owner gave explicit permission for this use, and the user can
  say who gave it and for what.

Refuse and stop when the goal is:

- Cloning a public figure, celebrity, politician, colleague, family member,
  or any third party from scraped or recorded audio without their permission.
- Impersonation: fake calls, fake endorsements, fraud, or making it sound
  like someone said something they never said.
- Presenting synthetic speech as a real recording without disclosure.
- Removing or defeating a watermark or AI-generated tag.
- Cloning a minor's voice.

When the boundary is unclear, ask one direct question: "Is this your own
voice, or do you have the owner's explicit permission?" Do not proceed on a
vague answer. Your own voice is a tool; someone else's voice is their
identity.

## When to use

Use this skill when the user asks to:

- Hear text spoken in their own voice (answers, scripts, lessons).
- Narrate long content: audiobook chapters, course material, product videos.
- Dub their own video into another language in their own voice.
- Prepare a clean reference recording for voice cloning.
- Plan a voice-clone feature for their own app, including consent flow,
  storage, deletion, and watermarking.

## Inputs to collect

1. **Whose voice:** own voice, or permission details.
2. **Reference audio:** 10–30 seconds of clean, single-speaker speech for
   zero-shot cloning; 6+ minutes of varied reading for a trained timbre
   model. One speaker only, no music, no echo, no background voices.
3. **Text or video:** what should be spoken, in which language.
4. **Use and disclosure:** where the output will be published and how it
   will be disclosed as synthetic.

## Workflow

### 1. Consent check

Record whose voice it is and the permission basis before touching audio.
No consent record, no cloning.

### 2. Reference quality check

Check the clip before generating: duration, clipping, loudness, noise
floor, silence, single speaker. Give a plain verdict (ok, warn, bad) with
one fix, for example "too quiet: speak closer to the mic". A bad reference
makes a bad clone; re-record first.

Guided recording presets that work well:

- **Quick:** about 1 minute of reading, usable at once with zero-shot cloning.
- **Standard:** about 6–7 minutes, enough to train a timbre model.
- **Pro:** about 15–20 minutes of varied text, best similarity.

### 3. Generate

- Split long text into segments; stream each segment as soon as it is ready.
- Use speech marks where supported: `[laugh]`, `[sigh]`, `[whisper]`,
  `[happy]`, `[slow]`, `[fast]`.
- For dubbing: transcribe first, translate, then speak in the cloned voice;
  keep the original music and effects track separate from the voice track.

### 4. Mark and disclose

- Every generated file carries an inaudible watermark and an
  "AI-generated" tag.
- Remind the user to disclose synthetic speech when publishing, where law
  or platform rules expect it.

### 5. Store and delete safely

- Voice samples are biometric data: encrypted, per-account, never shared,
  never used to train shared models.
- Deleting a voice deletes samples, embeddings, and generated files.
  Confirm deletion, do not just hide the voice.

## Licence-clean building blocks

When building this into a product, use only permissive parts. Verified
2026-12-14:

- Chatterbox (Resemble AI) — MIT code and weights, zero-shot multilingual.
- VoxCPM2 (OpenBMB) — Apache-2.0 code and weights, higher quality, more VRAM.
- Whisper — MIT, transcription.
- Applio / RVC — MIT, timbre training and voice conversion.
- Perth — MIT, inaudible watermark.

Do not ship non-commercial weights (for example CC BY-NC model weights) or
non-commercial app code in a commercial product, however good the demo
looks. Check the licence of the weights, not only the code.

## Proof check

Before calling a voice-clone task done, confirm:

- Consent basis recorded.
- Reference clip passed the quality check, or the warning was shown.
- Output plays, matches the text, and is in the requested language.
- Watermark and AI-generated tag are present.
- Disclosure reminder shown for publishing.
- The user knows how to delete the voice and its data.
