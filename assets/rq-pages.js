(() => {
    const panels = Array.from(document.querySelectorAll('.rq-panel'));
    const rqButtons = Array.from(document.querySelectorAll('.rq-button'));
    const allowed = new Set(panels.map((panel) => panel.id));
    const pageMatch = window.location.pathname.match(/rq([123])\.html$/);
    const selectedRq = pageMatch ? Number(pageMatch[1]) : 1;

    function syncRqSelection() {
        rqButtons.forEach((button) => {
            const match = button.getAttribute('href').match(/rq([123])\.html#/);
            const selected = match && Number(match[1]) === selectedRq;
            button.classList.toggle('active', Boolean(selected));
            if (selected) button.setAttribute('aria-current', 'page');
            else button.removeAttribute('aria-current');
        });
    }

    function showCurrentPanel() {
        const requested = window.location.hash.slice(1);
        const selected = allowed.has(requested) ? requested : 'introduction';
        panels.forEach((panel) => {
            const visible = panel.id === selected;
            panel.hidden = !visible;
            if (visible) panel.setAttribute('aria-current', 'location');
            else panel.removeAttribute('aria-current');
        });
        if (window.location.hash !== `#${selected}`) {
            window.history.replaceState(null, '', `#${selected}`);
        }
    }

    window.addEventListener('hashchange', showCurrentPanel);
    syncRqSelection();
    showCurrentPanel();
})();
