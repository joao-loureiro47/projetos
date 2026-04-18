import pandas as pd

input_file = "insa_tca.xlsx"

output_file = "saida.txt"

df = pd.read_excel(input_file, header=None)

col_indices = {
    "nome": 1,
    "food_type": 2,
    "calorias": 4,
    "gorduras": 6,
    "carboidratos": 12,
    "proteinas": 17
}

df_filtrado = df[list(col_indices.values())]
df_filtrado.columns = list(col_indices.keys())

df_filtrado.to_csv(output_file, sep="|", index=False)

print(f"✅ Ficheiro '{output_file}' criado com sucesso!")
