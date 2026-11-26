import pandas as pd, re
d=pd.read_csv('scopus.csv')
d['text']=(d['Title'].fillna('')+' . '+d['Abstract'].fillna('')+' . '+d['Author Keywords'].fillna('')).str.lower()
pos={
 'hash_of_data': r'hash(es|ed|ing)? (value|values|digest)?\s*(of|for) (the )?(patient|health|medical|sensor|vital|ehr|record|data|reading)|(data|record|ehr|reading|sensor data|health data)[^.]{0,40}hash(ed|es)?\b|hash[^.]{0,40}(stored|recorded|anchored|kept) (on|in) (the )?(blockchain|ledger|chain)',
 'onchain_hash': r'(blockchain|ledger|smart contract|ipfs)[^.]{0,80}hash|hash[^.]{0,80}(blockchain|ledger|ipfs)',
 'dedup': r'dedup|convergent encryption|message[- ]locked',
 'searchable': r'searchable encryption|keyword search|trapdoor|deterministic encryption',
 'sig_data': r'sign(s|ed|ing|ature)? (the |each )?(sensor |health |medical |patient )?(data|reading|record|message|packet)',
 'hmac_mac': r'\bhmac\b|message authentication code|\bmac\b',
 'integrity': r'integrity (verification|check|of (the )?(data|record|health))|tamper[- ]?(proof|evident|detection)',
 'sha': r'sha-?256|sha-?3|blake|keccak|md5',
 'pseud': r'pseudonym|hashed (identifier|id)|anonymi[sz]',
}
neg={
 'survey': r'\b(survey|systematic review|literature review|bibliometric|scientometric)\b',
 'ml_ids': r'intrusion detection|anomaly detection|deep learning|machine learning|federated',
 'auth_only': r'authentication (scheme|protocol)|key agreement|mutual authentication',
}
for k,p in {**pos,**neg}.items(): d[k]=d['text'].str.contains(p,regex=True)
d['score']=(2*d.hash_of_data+2*d.onchain_hash+3*d.dedup+2*d.searchable+d.sig_data+d.hmac_mac+d.integrity+d.sha+d.pseud
            -3*d.survey-1*d.ml_ids-1*(d.auth_only & ~(d.hash_of_data|d.onchain_hash|d.dedup|d.searchable)))
d['oa']=d['Open Access'].notna()
d.sort_values('score',ascending=False).to_pickle('scored.pkl')
print(d.score.value_counts().sort_index(ascending=False))
for t in [2,3,4]: print(t,(d.score>=t).sum(), (d[d.score>=t].oa).sum())
