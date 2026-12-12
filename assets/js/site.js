/* Runtime behaviors reconstructed from the Webflow interaction definitions. */
document.addEventListener("DOMContentLoaded", () => {
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // Webflow navbar: mobile menu and nested dropdown.
  const menu = document.querySelector(".nav_menu");
  const menuButton = document.querySelector(".nav_mobile-menu-button");
  if (menu && menuButton) {
    menuButton.setAttribute("aria-expanded", "false");
    menuButton.setAttribute("aria-label", "Ouvrir le menu");
    menuButton.addEventListener("click", () => {
      const open = menu.classList.toggle("is-open");
      menuButton.setAttribute("aria-expanded", String(open));
      menuButton.setAttribute("aria-label", open ? "Fermer le menu" : "Ouvrir le menu");
    });
    document.addEventListener("click", event => {
      if (!menu.contains(event.target) && !menuButton.contains(event.target)) {
        menu.classList.remove("is-open");
        menuButton.setAttribute("aria-expanded", "false");
        menuButton.setAttribute("aria-label", "Ouvrir le menu");
      }
    });
  }

  document.querySelectorAll(".nav_dropdown-menu > .nav_link").forEach(toggle => {
    toggle.setAttribute("aria-expanded", "false");
    toggle.addEventListener("click", event => {
      if (window.matchMedia("(max-width: 991px)").matches) {
        event.preventDefault();
        const parent = toggle.closest(".nav_dropdown-menu");
        const open = parent.classList.toggle("is-open");
        toggle.setAttribute("aria-expanded", String(open));
      }
    });
  });

  // Webflow IX3: text-button arrow moves 5px on hover.
  document.querySelectorAll(".text-button").forEach(button => {
    const arrow = button.querySelector(".button_icon");
    if (!arrow || reduceMotion) return;
    arrow.style.transition = "transform 250ms ease";
    button.addEventListener("mouseenter", () => { arrow.style.transform = "translateX(5px)"; });
    button.addEventListener("mouseleave", () => { arrow.style.transform = ""; });
    button.addEventListener("focusin", () => { arrow.style.transform = "translateX(5px)"; });
    button.addEventListener("focusout", () => { arrow.style.transform = ""; });
  });

  // Webflow IX3: linked cards fade and their images scale slightly on hover.
  document.querySelectorAll(".card-link, .card-plain-link").forEach(card => {
    const images = card.querySelectorAll("img");
    if (reduceMotion) return;
    card.addEventListener("mouseenter", () => {
      card.style.opacity = "0.8";
      images.forEach(img => { img.style.transition = "transform 200ms ease, opacity 200ms ease"; img.style.transform = "scale(1.02)"; img.style.opacity = "0.85"; });
    });
    card.addEventListener("mouseleave", () => {
      card.style.opacity = "";
      images.forEach(img => { img.style.transform = ""; img.style.opacity = ""; });
    });
  });

  // Webflow IX3: reveal images as their containing sections enter the viewport.
  if (!reduceMotion && "IntersectionObserver" in window) {
    const targets = document.querySelectorAll('[class^="image-ratio"] img:not(.content-block img):not(.card img):not(.card-link img):not(.avatar img), .rich-text img');
    targets.forEach(img => {
      img.style.opacity = "0";
      img.style.transform = "scale(0.9)";
      img.style.transition = "opacity 700ms ease, transform 700ms ease";
    });
    const observer = new IntersectionObserver(entries => {
      entries.forEach(entry => {
        if (!entry.isIntersecting) return;
        entry.target.style.opacity = "1";
        entry.target.style.transform = "scale(1)";
        observer.unobserve(entry.target);
      });
    }, { threshold: 0.15 });
    targets.forEach(img => observer.observe(img));
  }

  // Original Webflow links with href="#" remain inert, as in the source project.
  document.querySelectorAll('a[href="#"]').forEach(anchor => {
    anchor.addEventListener("click", event => event.preventDefault());
  });
});
