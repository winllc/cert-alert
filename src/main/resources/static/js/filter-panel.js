/*
 * The filter bar: filters kept behind a "Filters" button, and what is in force shown as chips.
 *
 * A page's filters are ordinary form controls inside a Bootstrap collapse (the panel). This
 * reads them, not the query they become, so a chip says what the person chose in the words
 * the form uses - "Certificates: Expiring soon", not "certificateStatus=EXPIRING_SOON" - and
 * pressing a chip puts that one control back and applies the filters again. Nothing about a
 * filter has to be written twice: a control added to a panel gets a chip by being there.
 *
 * A control is read as follows:
 *   select          a chip when its value is not empty: "<label>: <option text>"
 *   text, number,
 *   date, search    a chip when it holds something: "<label>: <value>"
 *   checkbox        a chip when ticked (data-chip-on, or its label), or, with data-chip-off,
 *                   when not ticked - for a switch whose "off" is itself a filter
 * The label is data-chip-label, else the control's <label>, else its aria-label. Disabled
 * controls, and controls marked data-chip="false", never make a chip.
 */
(function (window, $) {
    'use strict';

    function labelOf(control) {
        if (control.getAttribute('data-chip-label')) {
            return control.getAttribute('data-chip-label');
        }
        if (control.id) {
            var label = document.querySelector('label[for="' + control.id + '"]');
            if (label) {
                return label.textContent.trim();
            }
        }
        var wrapping = control.closest('label');
        if (wrapping) {
            return wrapping.textContent.trim();
        }
        return control.getAttribute('aria-label') || control.name || '';
    }

    /** What to put back for a control a chip is removed from. */
    function clear(control) {
        if (control.type === 'checkbox') {
            control.checked = !control.checked;
        } else if (control.tagName === 'SELECT') {
            var empty = Array.prototype.find.call(control.options, function (option) {
                return option.value === '';
            });
            control.value = empty ? '' : control.options[0].value;
        } else {
            control.value = '';
        }
    }

    /** The chips the panel's controls stand for, in the order they appear. */
    function read(controls) {
        var chips = [];
        controls.forEach(function (control) {
            if (control.disabled || control.getAttribute('data-chip') === 'false' || control.type === 'hidden') {
                return;
            }
            var text = null;
            if (control.type === 'checkbox') {
                if (control.checked) {
                    text = control.getAttribute('data-chip-on') || labelOf(control);
                } else if (control.getAttribute('data-chip-off')) {
                    text = control.getAttribute('data-chip-off');
                }
            } else if (control.tagName === 'SELECT') {
                if (control.value !== '' && control.selectedIndex >= 0) {
                    text = labelOf(control) + ': ' + control.options[control.selectedIndex].text.trim();
                }
            } else if (control.value && control.value.trim() !== '') {
                text = labelOf(control) + ': ' + control.value.trim();
            }
            if (text) {
                chips.push({text: text, control: control});
            }
        });
        return chips;
    }

    function chipButton(text) {
        var button = document.createElement('button');
        button.type = 'button';
        button.className = 'filter-chip';
        button.setAttribute('aria-label', 'Remove filter: ' + text);
        button.innerHTML = '<span>' + CertAlert.escapeHtml(text) + '</span>'
            + '<svg class="icon" aria-hidden="true"><use href="#icon-x"></use></svg>';
        return button;
    }

    /**
     * Wires a filter panel.
     *
     * @param options.panel    the element holding the filter controls (the collapse)
     * @param options.chips    where the chips go
     * @param options.count    the badge on the Filters button that says how many apply
     * @param options.controls the controls, where some live outside the panel; defaults to
     *                         every input and select inside it
     * @param options.apply    called after a chip is removed; without it the control is sent
     *                         the event (change, or input for a text box) it would have had
     *                         from the keyboard, so whatever listens to it does the rest
     * @param options.extra    returns more chips as [{text, remove}] - for a filter that is
     *                         not a control on the panel (a person followed from a link);
     *                         a chip with no remove says what is in force and is not a button
     * @param options.toggle   the Filters button, which takes focus when the last chip goes
 * @param options.live     re-draw the chips as the controls change; off for a form that
     *                         applies on submit, which calls render() when it does
     * @returns {render}
     */
    function attach(options) {
        var panel = options.panel;
        var chipsElement = options.chips;
        if (!panel || !chipsElement) {
            return {render: function () {}};
        }

        function controls() {
            return options.controls
                ? options.controls()
                : Array.prototype.slice.call(panel.querySelectorAll('input, select'));
        }

        function apply(control) {
            if (options.apply) {
                options.apply();
                return;
            }
            var textual = control.tagName === 'INPUT' && /^(text|search|email)$/.test(control.type);
            control.dispatchEvent(new Event(textual ? 'input' : 'change', {bubbles: true}));
        }

        function render() {
            var chips = read(controls());
            var extra = options.extra ? options.extra() : [];
            chipsElement.innerHTML = '';
            chips.forEach(function (chip) {
                var button = chipButton(chip.text);
                button.addEventListener('click', function () {
                    var at = position(button);
                    clear(chip.control);
                    apply(chip.control);
                    render();
                    focusAfterRemoval(at);
                });
                chipsElement.appendChild(button);
            });
            extra.forEach(function (chip) {
                var element;
                if (chip.remove) {
                    element = chipButton(chip.text);
                    element.addEventListener('click', function () {
                        var at = position(element);
                        chip.remove();
                        render();
                        focusAfterRemoval(at);
                    });
                } else {
                    element = document.createElement('span');
                    element.className = 'filter-chip filter-chip-fixed';
                    element.textContent = chip.text;
                }
                chipsElement.appendChild(element);
            });
            var total = chips.length + extra.length;
            if (options.count) {
                options.count.hidden = total === 0;
                options.count.textContent = String(total);
                options.count.setAttribute('aria-label', total + ' applied');
            }
        }

        function position(chip) {
            return Array.prototype.indexOf.call(chipsElement.querySelectorAll('button.filter-chip'), chip);
        }

        /**
         * The chips are drawn again once one is removed, so focus would fall to the top of
         * the page: it goes to the chip that took the removed one's place, or to the
         * Filters button when none are left.
         */
        function focusAfterRemoval(at) {
            var buttons = chipsElement.querySelectorAll('button.filter-chip');
            if (buttons.length) {
                buttons[Math.min(Math.max(at, 0), buttons.length - 1)].focus();
            } else if (options.toggle) {
                options.toggle.focus();
            }
        }

        if (options.live !== false) {
            var timer = null;
            var later = function () {
                window.clearTimeout(timer);
                timer = window.setTimeout(render, 60);
            };
            panel.addEventListener('change', later);
            panel.addEventListener('input', later);
        }
        render();
        return {render: render};
    }

    window.CertAlert = window.CertAlert || {};
    window.CertAlert.FilterPanel = {attach: attach};
})(window, jQuery);
