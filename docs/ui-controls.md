# Shared UI controls

## Actions and navigation

Reuse the existing component and theme classes whenever adding a control. In
action rows and menus, navigation uses `<a class="button-link secondary">`;
operations use `<button class="secondary">`. Reserve ordinary text links for
inline prose. Keep destructive operations on the existing `danger` treatment.
Do not invent page-specific button colors, padding, or typography.

Keep the shared foreground/background pair on Save actions; an accent-colored
label on a primary action background can become unreadable. Check all six
palettes, including light themes, at rest and on hover. Enabled action text must
have at least 4.5:1 contrast. Disabled profile actions use readable muted text
on a theme surface rather than fading the whole control. Inspect rendered
controls as well as palette tokens, since more specific selectors can override
the shared text color.

Saved-profile overflow menus use `.compact-profile-more`; links and buttons
must share full-width, left-aligned action styling. Conditional actions must
retain their `hidden` behavior. Check hover, visible keyboard focus, keyboard
activation, and mobile layout against adjacent controls before shipping.

For compact opt-in controls beside actions, `.toggle-action` wraps a native
checkbox followed by a `.button-link.secondary` span. It preserves native
Space-key behavior while sharing action sizing and focus treatment. A small
square-edged switch track keeps the idle control unobtrusive; thumb position
indicates checked state without relying on color. Align its click-target height
with adjacent actions, rather than borrowing the taller text-field height.
Hide feature-specific controls when the current instance role cannot use them.
Remote Terminal dialog footers use the same compact switch beside Save, including
the shared 42px mobile action height. Keep conflict resolution in the central
workspace; each editor only needs the switch and an attention link.

Mainframe uses the shared workspace tabs with role-specific panels. Capability
previews are limited to two lines and a remaining-count label. Their full list uses
a themed, bounded popover outside the table's clipping area, available on hover,
keyboard focus and tap. Escape and an outside tap dismiss it. Position the popup
above or below its trigger without covering the trigger itself.

## Typography and workspace hierarchy

Use the shared interface font for prose, labels, headings and navigation; keep
technical multiline input, terminal content and code in the shared monospace
font. Both follow text scale. Reserve accent colors for actions, focus, or
status rather than decorating every heading. Keep density and palette controls
independent of the visual hierarchy.

The dashboard and recording case journal reuse the same permitted-tool search
component. Keep new-case navigation hidden when the user lacks investigations
access or already has an open case. An in-case launcher must only describe
recording to that journal when it is the user's currently recording case.

Synthetic screenshots: [dashboard](images/workspace-dashboard.png) and
[mobile case](images/workspace-case-mobile.png).

## Fields

`static/appearance.css` owns sizing for ordinary single-line inputs, native
single-choice selects, and enhanced `.toolkit-select-trigger` controls. Use these
shared rules when adding a form; avoid page-specific heights, font sizes, line
heights, or vertical padding for these controls.

`--ui-field-height` combines the density's minimum height with room for the shared
text line and padding. Compact controls start at 34px, comfortable controls at
40px, and viewports at or below 900px use at least 44px. Enlarging text increases
the height when needed. The shared declarations override legacy page styles so
native inputs and enhanced selects cannot drift apart at larger text scales.

Multiline textareas share field typography and padding, while keeping their rows,
editor heights and resizing behavior. Mobile/touch fields use at least 16px text
and honor larger text scaling. The hidden terminal input capture is excluded.

For stacked field groups, reuse `.form` so each label/input pair is separated
from the preceding field. Column-count classes such as `.ntp-options` require
their grid container class; they do not supply display or spacing on their own.

Field widths belong to the form layout: paired metadata can use equal columns,
while a hostname can take more space than its port. Multi-select/list
boxes, file pickers, ranges, colors, checkboxes, radios and action buttons have
separate sizing requirements and are excluded from the single-line field rule.

For visual regression checks, compare text inputs and dropdowns at 90%, 100%,
110% and 125% text size, both densities, and desktop/mobile widths. Include
fields inside dialogs and details sections, and check for clipped text or page
overflow. New and Edit Host must share the same control treatment as other pages.

## Retained result exports

For tabular run exports, place **Export CSV** in the existing result action row
using `.button-link.secondary`. Show it only when retained results are available.
Export the complete retained table, independent of page/filter state, and document
when a tool retains aggregates instead of individual samples. Reuse `table_csv`
from `csv_exports.py` for bounded tables and its spreadsheet-safe text handling.
Routes must enforce both tool access and run ownership, use attachment/no-store
headers, and read saved results without rerunning the tool. Keep tool-specific
columns explicit; do not flatten arbitrary stored configuration or credentials.
