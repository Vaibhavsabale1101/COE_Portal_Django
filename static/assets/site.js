
// ========================================
// MOBILE NAVIGATION
// ========================================

const menu = document.querySelector('.menu-toggle');
const navigation = document.querySelector('#navigation');

menu?.addEventListener('click', () => {
    const isOpen = menu.getAttribute('aria-expanded') !== 'true';

    menu.setAttribute('aria-expanded', String(isOpen));
    navigation?.classList.toggle('open', isOpen);
});


// ========================================
// LABORATORIES AND PORTAL DROPDOWNS
// ========================================

const dropdownButtons = document.querySelectorAll('.lab-toggle');
const dropdownGroups = document.querySelectorAll('.navgroup');

const mobileView = window.matchMedia('(max-width: 1100px)');

function closeDropdown(group) {
    if (!group) return;

    group.classList.remove('expanded');

    const button = group.querySelector('.lab-toggle');
    button?.setAttribute('aria-expanded', 'false');
}

function closeAllDropdowns() {
    dropdownGroups.forEach(group => closeDropdown(group));
}

function toggleDropdown(group) {
    if (!group) return;

    const alreadyOpen = group.classList.contains('expanded');

    closeAllDropdowns();

    if (!alreadyOpen) {
        group.classList.add('expanded');

        const button = group.querySelector('.lab-toggle');
        button?.setAttribute('aria-expanded', 'true');
    }
}


// DESKTOP: Keep existing arrow behaviour
dropdownButtons.forEach(button => {

    button.addEventListener('click', event => {

        event.preventDefault();
        event.stopPropagation();

        if (mobileView.matches) return;

        toggleDropdown(button.closest('.navgroup'));

    });

});



dropdownButtons.forEach(button => {

    button.addEventListener('click', function (event) {

        event.preventDefault();
        event.stopPropagation();

        // Get the exact dropdown ID from the button
        const dropdownId = button.getAttribute('aria-controls');

        const dropdown = document.getElementById(dropdownId);

        const parentGroup = button.closest('.navgroup');

        if (!dropdown || !parentGroup) {
            console.error('Dropdown not found:', dropdownId);
            return;
        }

        const isOpen = parentGroup.classList.contains('expanded');

        // Close all other dropdowns
        closeAllDropdowns();

        // Toggle selected dropdown
        if (!isOpen) {
            parentGroup.classList.add('expanded');
            button.setAttribute('aria-expanded', 'true');
        }

    });

});


// Close dropdown when clicking outside
document.addEventListener('click', event => {

    if (!event.target.closest('.navgroup')) {
        closeAllDropdowns();
    }

});


// Close mobile menu after selecting an option
document.querySelectorAll('.dropdown a').forEach(link => {

    link.addEventListener('click', () => {

        closeAllDropdowns();

        if (mobileView.matches) {
            navigation?.classList.remove('open');
            menu?.setAttribute('aria-expanded', 'false');
        }

    });

});


// Escape key
document.addEventListener('keydown', event => {

    if (event.key === 'Escape') {

        closeAllDropdowns();

        navigation?.classList.remove('open');
        menu?.setAttribute('aria-expanded', 'false');

    }

});


// ========================================
// ENQUIRY FORM
// ========================================

document.querySelector('#enquiry-form')?.addEventListener('submit', event => {

    event.preventDefault();

    const form = new FormData(event.target);

    const body = `Name: ${form.get('name')}
Email: ${form.get('email')}
Phone: ${form.get('phone') || 'Not provided'}

${form.get('message')}`;

    const url =
        'mailto:coegpkolhapur@gmail.com?subject=' +
        encodeURIComponent('COE Enquiry: ' + form.get('topic')) +
        '&body=' +
        encodeURIComponent(body);

    window.location.href = url;

    const status = document.querySelector('#enquiry-status');

    if (status) {
        status.textContent =
            'Your email application has been requested. If it did not open, email coegpkolhapur@gmail.com directly. Your enquiry has not been submitted through this website.';
    }

});
