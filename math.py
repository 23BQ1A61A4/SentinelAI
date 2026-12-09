# AI RESEARCH ASSISTANT USING RAG
## Important Mathematical Formulas

### 1. Text Chunking

Text chunking divides large documents into smaller pieces for efficient processing.

Formula:

N = ceil((L - O) / (C - O))

Where:
- N = Number of chunks
- L = Total text length
- C = Chunk size
- O = Chunk overlap

Project settings:
- Chunk Size = 1000
- Chunk Overlap = 200

### 2. TF-IDF

TF-IDF stands for Term Frequency–Inverse Document Frequency. It measures the importance of a word in a document.

Formula:

TF-IDF = TF × IDF

IDF = log(N / DF)

Where:
- TF = Term Frequency
- IDF = Inverse Document Frequency
- N = Total number of documents
- DF = Number of documents containing the term

Note: My project uses embeddings rather than TF-IDF.

### 3. Text Embeddings

Embeddings convert text into numerical vectors that represent semantic meaning.

Example:

Text: "Machine Learning"

Embedding: [0.25, 0.61, -0.32, 0.85]

Model used: nomic-embed-text

### 4. Cosine Similarity

Cosine similarity measures the similarity between two vectors.

Formula:

Similarity(A, B) = (A · B) / (||A|| × ||B||)

Where:
- A = Document vector
- B = Question vector
- A · B = Dot product
- ||A|| and ||B|| = Vector magnitudes

A higher cosine similarity generally indicates greater similarity between vectors.

### 5. Top-K Retrieval

Top-K retrieval selects the K most relevant document chunks for a user question.

Formula:

R(q) = TopK(Similarity(q, dᵢ))

Where:
- q = User question
- dᵢ = Document chunks
- K = Number of chunks retrieved

### 6. Retrieval-Augmented Generation (RAG)

RAG combines information retrieval with language generation.

Formula:

Answer = LLM(Question, Retrieved Context)

Where:
- Question = User's input
- Retrieved Context = Relevant information from uploaded documents
- LLM = Large Language Model
- Answer = Generated response

### 7. Language Model Probability

A language model predicts the next token based on previously generated tokens.

Formula:

P(x₁, x₂, ..., xₙ) = ∏ P(xᵢ | x₁, ..., xᵢ₋₁)

Where:
- xᵢ = Current token
- Previous tokens = Context
- P = Probability

### Technologies Used

- Python – Main programming language
- Streamlit – User interface
- LangChain – Connects RAG components
- Ollama – Runs language models locally
- Llama 3.2 – Generates answers
- nomic-embed-text – Generates embeddings
- FAISS – Vector similarity search
- PyPDF – Extracts PDF text
- python-docx – Extracts DOCX text

### Important Interview Points

1. RAG stands for Retrieval-Augmented Generation.
2. Embeddings convert text into numerical vectors.
3. Cosine similarity measures vector similarity.
4. FAISS performs vector similarity search.
5. Chunking divides large documents into smaller pieces.
6. Top-K retrieval selects relevant chunks.
7. Llama 3.2 generates answers using retrieved context.
8. Streamlit provides the web interface.

**Note:** These are the mathematical concepts behind the project. The project uses libraries such as LangChain, Ollama and FAISS to perform the corresponding operations rather than manually implementing every formula.