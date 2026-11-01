{{-- Animated navbar mark. At the top of the page the figure sits on the
     shield and fishes, drawn large enough to spill below the bar; once the
     page scrolls (.nav.scrolled, set by ui.js) it stands up holding the shield,
     small enough for the bar. Motion is in app.css under "Animated logo". --}}
<svg class="logo logo-anim nav-mark" viewBox="0 0 580 540" fill="none" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">
    <g class="la-shield-g">
        <path class="logo-shield la-shield" d="M22 295H290V380C290 450 232 497 156 522C80 497 22 450 22 380Z"/>
        <path class="logo-tick la-tick" d="M100 386 140 426 214 352" stroke-width="32"/>
    </g>
    <g class="la-rod">
        <path class="logo-ink" d="M155 272 478 40" stroke-width="18"/>
        <g class="la-bob">
            <path class="logo-line la-line" d="M478 40V420" stroke-width="6"/>
            <circle class="logo-shield la-float" cx="478" cy="437" r="21"/>
        </g>
    </g>
    <g class="la-wave-g">
        <path class="logo-wave la-wave" d="M300 468C332 450 368 486 408 468S480 448 520 468S580 486 600 468" stroke-width="16"/>
    </g>
    <g class="la-sit">
        <g class="logo-ink" stroke-width="22">
            <circle cx="123" cy="125" r="34"/>
            <path d="M123 160V286H258L298 358"/>
            <path d="M125 208 186 238 160 268M128 230 172 254"/>
        </g>
        <circle class="logo-eye" cx="134" cy="122" r="7"/>
    </g>
    <g class="la-stand">
        <path class="la-stand-line" d="M302 34V170" stroke-width="7"/>
        <circle class="logo-shield" cx="302" cy="188" r="21"/>
        <g class="logo-ink">
            <path d="M206 223C222 178 245 92 302 30" stroke-width="18"/>
            <circle cx="165" cy="104" r="40" stroke-width="16"/>
            <path d="M176 146V223M176 223 143 284M176 223 202 284M128 290H143M202 290H216" stroke-width="18"/>
            <path d="M174 154C142 147 104 150 74 157" stroke-width="18"/>
            <path d="M176 160 191 180 220 168" stroke-width="15"/>
            <path d="M154 116Q167 126 179 116" stroke-width="7"/>
        </g>
        <circle class="logo-eye" cx="152" cy="97" r="7"/>
        <circle class="logo-eye" cx="178" cy="97" r="7"/>
        <circle class="logo-eye" cx="221" cy="167" r="12"/>
    </g>
</svg>
