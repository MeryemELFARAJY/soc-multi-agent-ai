import os
import json
import random
import logging
import requests
from datetime import datetime

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')
logger = logging.getLogger(__name__)

OUTPUT_FILE = os.path.join("datas", "Breach_DB", "breach_extracted_clean.csv")
TARGET_LINES = 10000

# Nom de domaines fictifs très courants pour simuler des victimes
VICTIM_DOMAINS = ["gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "protonmail.com", "aol.com"]

def get_real_hibp_breaches():
    """
    Appel API GRATUIT et PUBLIC : Récupère les vrais métadonnées des breaches HIBP.
    Pas besoin de clé API pour cet endpoint spécifique.
    """
    logger.info("Téléchargement des vrais breaches HIBP depuis /breaches (Gratuit)...")
    
    try:
        # L'endpoint /breaches est public, pas de clé API requise
        response = requests.get(
            "https://haveibeenpwned.com/api/v3/breaches",
            headers={"user-agent": "SOC-Platform-Research"},
            timeout=15
        )
        response.raise_for_status()
        breaches = response.json()
        
        # Filtrer pour ne garder que les breaches vérifiés et non retirés
        valid_breaches = [
            b for b in breaches 
            if b.get("IsVerified") and not b.get("IsRetired") and not b.get("IsSpamList")
        ]
        
        logger.info(f"✅ {len(valid_breaches)} vrais breaches HIBP vérifiés téléchargés.")
        logger.info(f"Exemples : {[b['Name'] for b in valid_breaches[:5]]}")
        return valid_breaches
        
    except Exception as e:
        logger.error(f"Erreur lors du téléchargement (vérifiez votre connexion): {e}")
        return None

def generate_realistic_dataset(breaches):
    """
    Génère 10 000 lignes au format réaliste :
    - Emails synthétiques (pour la vie privée)
    - Vrais noms de breaches (ex: Adobe, LinkedIn)
    - Vraies dates de fuites
    - Vraies classes de données compromises
    """
    if not breaches: return
    
    logger.info(f"Génération de {TARGET_LINES} entrées réalistes...")
    buffer = []
    
    for i in range(TARGET_LINES):
        # Choisir 1 à 3 breaches aléatoires pour simuler une victime multi-fuites
        num_breaches = random.randint(1, 3)
        selected_breaches = random.sample(breaches, min(num_breaches, len(breaches)))
        
        # Créer les métadonnées réalistes au format JSON
        breach_meta = [
            {
                "name": b.get("Name"),
                "domain": b.get("Domain"),
                "breach_date": b.get("BreachDate"),
                "pwn_count": b.get("PwnCount"),
                "data_classes": b.get("DataClasses", [])
            }
            for b in selected_breaches
        ]
        
        # Générer un email synthétique (ex: victim12345@gmail.com)
        user_id = random.randint(10000, 99999)
        domain = random.choice(VICTIM_DOMAINS)
        email = f"victim{user_id}@{domain}"
        
        # Formater pour le CSV : la colonne brute contiendra le JSON des vrais métadonnées HIBP
        json_str = json.dumps(breach_meta, ensure_ascii=False).replace('"', '""')
        buffer.append(f'"{email}","{json_str}","email","breach_db"')
        
        if (i + 1) % 2500 == 0:
            logger.info(f"Progression : {i + 1}/{TARGET_LINES} lignes...")
            
    # Sauvegarde
    logger.info("Écriture du fichier CSV final...")
    os.makedirs(os.path.dirname(OUTPUT_FILE), exist_ok=True)
    with open(OUTPUT_FILE, 'w', encoding='utf-8') as f:
        f.write("email,password_hash,indicator_type,source\n")
        f.write("\n".join(buffer))
        
    logger.info(f"✅ TERMINÉ ! {len(buffer)} lignes réalistes sauvegardées.")
    logger.info(f"Le fichier contient les vrais noms de breaches HIBP et leurs vraies métadonnées.")

if __name__ == "__main__":
    breaches = get_real_hibp_breaches()
    if breaches:
        generate_realistic_dataset(breaches)
