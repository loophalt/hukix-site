# Hukix Skill — Pixel Art

**Skill name:** `pixel-art`

**Purpose:** Create game-ready pixel art sprites, icons, and tiles at exact
pixel sizes, with clean palettes and export settings engines accept.

## When to use

- The user wants a sprite, icon, tile, or character at 16x16, 32x32, 64x64,
  or another stated size.
- Existing pixel art needs palette cleanup, animation frames, or resizing
  without blur.

## Workflow

1. **Size and palette first.** Confirm canvas size, colour limit, and style
   (outline or none, light direction). Small canvas means every pixel earns
   its place.
2. **Silhouette before detail.** Block the readable shape in one colour;
   if it does not read at 1x, detail will not save it.
3. **Shade in steps.** Two or three values per material, one light source,
   clusters over single stray pixels. Avoid pillow shading.
4. **Animation on a grid.** Frames share anchor points; feet/ground contact
   stays planted unless the motion lifts it. Preview at real speed.
5. **Export clean.** Nearest-neighbour scaling only, transparent background
   where needed, sprite sheet with named frames for engine import.
6. **Proof check.** View at 1x and 4x: readable silhouette, no semi-
   transparent edge pixels, palette count as agreed, file dimensions exact.

## Output

The image file(s), palette list, and export notes (size, frames, anchor).

## Source note

Idea seen in the public skills directory (willibrandon/pixel-plugin, MIT).
Written in Hukix's own words; no text copied.
