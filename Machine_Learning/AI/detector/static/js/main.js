document.addEventListener("DOMContentLoaded", () => {
  const toggle = document.querySelector("[data-nav-toggle]");
  const navigation = document.querySelector("[data-navigation]");
  if (toggle && navigation) {
    toggle.addEventListener("click", () => {
      const open = navigation.classList.toggle("is-open");
      toggle.setAttribute("aria-expanded", String(open));
    });
  }

  const input = document.querySelector(".analysis-form textarea");
  const counter = document.querySelector("[data-char-count]");
  if (input && counter) {
    const updateCount = () => { counter.textContent = `${input.value.length} / ${input.maxLength}`; };
    input.addEventListener("input", updateCount);
    updateCount();
  }
});