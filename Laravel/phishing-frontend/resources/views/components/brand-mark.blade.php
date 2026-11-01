{{-- PanshengGuard mark, "Sitting on the Shield": a figure fishing from the
     shield, its line down to a float on the water. Colours come from the
     --logo-* tokens in app.css, so it follows the light and dark themes. --}}
<svg {{ $attributes->merge(['class' => 'logo']) }} viewBox="0 0 580 540" fill="none" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">
    <path class="logo-shield" d="M22 295H290V380C290 450 232 497 156 522C80 497 22 450 22 380Z"/>
    <path class="logo-tick" d="M100 386 140 426 214 352" stroke-width="30"/>
    <path class="logo-ink" d="M155 272 478 40" stroke-width="18"/>
    <path class="logo-line" d="M478 40V420" stroke-width="6"/>
    <circle class="logo-shield" cx="478" cy="437" r="21"/>
    <path class="logo-wave" d="M320 468C352 450 388 486 428 468S500 448 540 468" stroke-width="15"/>
    <g class="logo-ink" stroke-width="20">
        <circle cx="123" cy="125" r="34"/>
        <path d="M123 160V286H258L298 358"/>
        <path d="M125 208 186 238 160 268M128 230 172 254"/>
    </g>
    <circle class="logo-eye" cx="134" cy="122" r="7"/>
</svg>
