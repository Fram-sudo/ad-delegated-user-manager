document.addEventListener('DOMContentLoaded', function () {
    var btn = document.getElementById('generate-btn');
    if (!btn) return;
    btn.addEventListener('click', async function () {
        const response = await fetch('/api/generate-password');
        const data = await response.json();
        document.getElementById('password-field').value = data.password;
    });
});
