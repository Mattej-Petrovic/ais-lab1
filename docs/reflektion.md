Reflektion — Lab 1: Centraliserad säkerhetsövervakning med AI-stödd hotdetektion

Den här labben var utan tvekan den mest utmanande jag gjort hittills, även med tillgång till både klasskamrater och AI-verktyg som stöd. Men det är också den jag lärt mig mest av.



En stor del av arbetet bestod av felsökning. Jag fick starta om både setup och hela labben flera gånger efter att ha kommit en bra bit in, ofta för att en enskild rad på fel ställe i en konfigurationsfil bröt hela kedjan. Det lärde mig hur känsliga säkerhetssystem faktiskt är, och hur viktigt det är att förstå vad man gör snarare än att bara kopiera en lösning. En snabb fix på ett problem skapade ofta nya problem längre fram, och ju längre in i labben man kom desto dyrare blev misstagen tidsmässigt.



Jag fick en betydligt djupare förståelse för hur ett SIEM fungerar i praktiken, inte bara konceptuellt. Att skriva egna detektionsregler, koppla dem till MITRE ATT&CK-taktiker och sedan faktiskt se dem trigga på riktiga attacker var en annan sak än att bara läsa om det. Jag förstår nu hur Wazuh tar emot loggar från en agent, analyserar dem mot ett regelset och genererar larm i realtid.



En av de mest intressanta delarna var jämförelsen mellan regelbaserad och AI-stödd detektion. Regelbaserade regler är precisa och förutsägbara, de triggar exakt när ett känt mönster matchar, men de missar det de inte är programmerade att leta efter. AI-modellen (Isolation Forest) hittade anomalier som ingen specifik regel täckte, händelser som avvek statistiskt från baslinjen. Kombinationen gav 62% bättre täckning än regelbaserad detektion ensam, vilket visar att de två metoderna kompletterar varandra snarare än ersätter.



Det som stannar kvar mest är känslan av att jobba med ett verktyg på det sättet det faktiskt används i verkligheten, inte en förenklad skolmiljö utan en riktig stack med Docker, agenter och automatiserade responser. Det var tungt, men det var värt det.
