# Design direction: eGuard ZTNA Manager (Windows tray window)

Reading this as: a small desktop utility for office staff who open an internal application and leave, in the
visual language of the eGuard admin portal, dial ENERGY 1 / RHYTHM 2 / MOTION 1.

- Job of the window: open an application. Everything else is support and stays out of the way.
- Source of identity: the admin portal tokens (`ui-foundation.css`) and the official blue logo. No new brand assets.
- Colour: primary `#006adc` (portal hover blue; white on `#177dfa` is only 3.93:1), tint `#e8f1fe`, text `#262d3e`,
  muted text `#5b6178`, surface `#ffffff`, page `#f4f7fb`, divider `#dbe3ee`, control border `#8490a5`.
  States: success `#13713a`, warning `#8a5300`, danger `#b91c1c`. State is always colour plus text.
- Primary blue is reserved for the one main action per screen and the current-location marker.
- Type: Segoe UI (Windows system font, same as the portal stack). 14px body, 12px minimum, 20px screen title.
- Radius: 8px controls, 12px panels, pills only for status. One container layer; group with space and dividers.
- Motion: hover, focus and disclosure only.
- Theme: light, matching the portal.
