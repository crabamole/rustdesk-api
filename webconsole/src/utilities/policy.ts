/*!
Mapping between the Policy page's dropdowns and a strategy's options.
*/

/** Dropdown value for a setting absent from the policy. */
export const NOT_MANAGED = '__not_managed__';

export function choicesFromOptions(keys: string[], options: Record<string, string>): Record<string, string> {
    return Object.fromEntries(keys.map((k) => [k, k in options ? options[k] : NOT_MANAGED]));
}

export function optionsFromChoices(choices: Record<string, string>): Record<string, string> {
    return Object.fromEntries(Object.entries(choices).filter(([, v]) => v !== NOT_MANAGED));
}

const VALUE_LABELS: Record<string, string> = {
    Y: 'Allowed',
    N: 'Denied',
    custom: 'Custom',
    full: 'Full access',
    view: 'Screen share only',
};

// For this key Y restricts the clipboard, so the generic "Allowed"/"Denied" would mislead.
const KEY_VALUE_LABELS: Record<string, Record<string, string>> = {
    'one-way-clipboard-redirection': { Y: 'Viewer → device only', N: 'Both directions' },
};

export function valueLabel(value: string, key = ''): string {
    return KEY_VALUE_LABELS[key]?.[value] ?? VALUE_LABELS[value] ?? value;
}
