// Transmet un lien a Saspect. Aucun acces au contenu des pages : Saspect refait tous les controles.
const HOTE = 'fr.saspect.hote';
const TITRE = "Saspect : clic droit sur un lien pour l'ouvrir en sécurité";

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: 'ouvrir-avec-saspect',
      title: 'Ouvrir avec Saspect',
      contexts: ['link'],
      targetUrlPatterns: ['http://*/*', 'https://*/*']
    });
  });
});

function afficher(erreur) {
  chrome.action.setBadgeBackgroundColor({ color: '#B3261E' });
  chrome.action.setBadgeText({ text: erreur ? '!' : '' });
  chrome.action.setTitle({ title: erreur ? `Saspect : ${erreur}` : TITRE });
}

chrome.contextMenus.onClicked.addListener((info) => {
  if (info.menuItemId !== 'ouvrir-avec-saspect' || !info.linkUrl) return;
  chrome.runtime.sendNativeMessage(HOTE, { url: info.linkUrl }, (reponse) => {
    if (chrome.runtime.lastError) {
      afficher(`programme injoignable (${chrome.runtime.lastError.message})`);
    } else if (!reponse || reponse.ok !== true) {
      afficher((reponse && reponse.raison) || 'lien refusé');
    } else {
      afficher('');
    }
  });
});
