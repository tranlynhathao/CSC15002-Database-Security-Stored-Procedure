# Media

`01` to `06` are captures of the running application with synthetic data. The two diagrams show the path of a grade: how it is encrypted, signed, stored and verified.

| Source | Exports | Used for |
|---|---|---|
| `grade-path.drawio` | `grade-path.svg`, `grade-path-dark.svg` | the main README |
| `grade-path-narrow.drawio` | `grade-path-narrow.svg`, `grade-path-narrow-dark.svg` | the main README on screens under 600 px |

Rebuild the exports with the draw.io desktop app's command line:

```bash
cd docs/security/media
for name in grade-path grade-path-narrow; do
  drawio -x -f svg --theme light -o $name.svg $name.drawio
  drawio -x -f svg --theme dark -o $name-dark.svg $name.drawio
done
```

Icons: [Lucide](https://lucide.dev) 1.94.0, ISC licence.
